use std::path::{Path, PathBuf};
use std::process::Command;

use forge_connect::ForgeProvider;
use forge_connect::runner_report::Destination;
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
    let dest = Destination::new(
        ForgeProvider::Forgejo,
        "https://forge.example",
        "owner/repo",
    )
    .unwrap();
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

    let (target, result, _) = write_target_and_result(
        temp.path(),
        &trusted,
        reference,
        &trusted_commit,
        &trusted_tree,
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

    let (target, result, _) =
        write_target_and_result(temp.path(), &repo, reference, &commit, &tree);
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
fn report_accepts_azure_devops_host_aliases_and_enforces_revision_and_idempotency() {
    let temp = TempDir::new("azure-devops-host");
    let reference = "refs/heads/proposal";
    let repo = temp.path().join("repo");
    let (commit, tree) = init_repo_with_commit(&repo, "ado-test\n", reference);

    for host_alias in ["azure-devops", "azure_devops"] {
        let target = temp.path().join(format!("target-{host_alias}.json"));
        let result = temp.path().join(format!("result-{host_alias}.json"));
        let db = temp.path().join(format!("supremal-{host_alias}.db"));
        std::fs::write(
            &target,
            json!({
                "host": host_alias,
                "origin": "https://dev.azure.com",
                "repository": "acme/Project One/repo",
                "git_dir": repo,
                "current_ref": reference,
                "store": db,
                "check": "build",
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
                "log_url": "https://logs.example/ado",
            })
            .to_string(),
        )
        .unwrap();

        let output = Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["runner", "report"])
            .arg(&target)
            .arg(&result)
            .env_remove("SUP_AZURE_DEVOPS_BEARER_TOKEN")
            .env_remove("SUP_AZURE_DEVOPS_PAT")
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            !stderr.contains("unknown runner result host"),
            "host alias {host_alias} should be accepted: {stderr}"
        );
        assert!(stderr.contains("invalid credentials"), "{stderr}");

        // Pre-seed a newer attempt in SQLite and verify superseded outcome in --json mode.
        let dest = Destination::new(
            ForgeProvider::AzureDevOps,
            "https://dev.azure.com",
            "acme/Project One/repo",
        )
        .unwrap();
        let revision = Revision {
            commit: &commit,
            tree: &tree,
        };
        let rep = RunnerReport::new(
            RunnerResult {
                tested: revision,
                check: "build",
                attempt: 1,
                conclusion: Conclusion::Success,
                log_url: "https://logs.example/ado",
            },
            revision,
            TrustClass::Trusted,
        )
        .unwrap();
        let stream = dest.stream_id(&rep);
        let mut store = SqliteStore::open(&db).unwrap();
        store.start_runner_delivery(&stream, 2, "newer").unwrap();
        store.finish_runner_delivery(&stream, 2, None).unwrap();
        drop(store);

        let output = Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["runner", "report", "--json"])
            .arg(&target)
            .arg(&result)
            .env_remove("SUP_AZURE_DEVOPS_BEARER_TOKEN")
            .env_remove("SUP_AZURE_DEVOPS_PAT")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let body: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["data"]["outcome"], "superseded");
    }
}
