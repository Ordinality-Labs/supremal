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
fn report_isolates_untrusted_repo_from_inherited_git_env_and_local_hooks_and_fsmonitor() {
    let dir = std::env::temp_dir().join(format!("sup-runner-hardening-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let repo = dir.join("target-repo");
    let decoy = dir.join("decoy-repo");
    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };

    std::fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "--initial-branch=main"]);
    std::fs::write(repo.join("file.txt"), "trusted content\n").unwrap();
    run_git(&repo, &["add", "file.txt"]);
    run_git(&repo, &["commit", "-m", "target commit"]);
    let commit = run_git(&repo, &["rev-parse", "HEAD^{commit}"]);
    let tree = run_git(&repo, &["rev-parse", "HEAD^{tree}"]);

    std::fs::create_dir_all(&decoy).unwrap();
    run_git(&decoy, &["init", "--initial-branch=main"]);
    std::fs::write(decoy.join("decoy.txt"), "decoy content\n").unwrap();
    run_git(&decoy, &["add", "decoy.txt"]);
    run_git(&decoy, &["commit", "-m", "decoy commit"]);

    let marker = dir.join("hostile-executed");
    let hooks_dir = dir.join("hostile-hooks");
    std::fs::create_dir_all(&hooks_dir).unwrap();
    let fsmonitor_cmd = if cfg!(windows) {
        let script = dir.join("fsmonitor.cmd");
        std::fs::write(
            &script,
            format!("@echo pwned > \"{}\"\r\n@exit /b 1\r\n", marker.display()),
        )
        .unwrap();
        script.to_string_lossy().into_owned()
    } else {
        let script = dir.join("fsmonitor.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho pwned > \"{}\"\nexit 1\n", marker.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        script.to_string_lossy().into_owned()
    };

    run_git(
        &repo,
        &["config", "--local", "core.fsmonitor", &fsmonitor_cmd],
    );
    run_git(
        &repo,
        &[
            "config",
            "--local",
            "core.hooksPath",
            &hooks_dir.to_string_lossy(),
        ],
    );

    let db = dir.join("supremal.db");
    let dest = Destination::new(Host::Forgejo, "https://forge.example", "owner/repo").unwrap();
    let revision = Revision {
        commit: &commit,
        tree: &tree,
    };
    let expected_report = RunnerReport::new(
        RunnerResult {
            tested: revision,
            check: "build",
            attempt: 1,
            conclusion: Conclusion::Success,
            log_url: "https://logs.example/build",
        },
        revision,
        TrustClass::Untrusted,
    )
    .unwrap();
    let stream = dest.stream_id(&expected_report);
    let mut store = SqliteStore::open(&db).unwrap();
    store.start_runner_delivery(&stream, 2, "newer").unwrap();
    store.finish_runner_delivery(&stream, 2, None).unwrap();
    drop(store);

    let target = dir.join("target.json");
    let result = dir.join("result.json");
    std::fs::write(
        &target,
        json!({
            "host": "forgejo",
            "repository": "owner/repo",
            "origin": "https://forge.example",
            "git_dir": repo,
            "current_ref": "refs/heads/main",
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

    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["runner", "report", "--json"])
        .arg(&target)
        .arg(&result)
        .env("GIT_DIR", decoy.join(".git"))
        .env("GIT_WORK_TREE", &decoy)
        .env(
            "GIT_CONFIG_PARAMETERS",
            format!("'core.fsmonitor={fsmonitor_cmd}' 'core.bare=true'"),
        )
        .env_remove("SUP_FORGEJO_REPORT_TOKEN")
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "runner report failed under hostile env/config:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["outcome"], "superseded");
    assert!(
        !marker.exists(),
        "hostile core.fsmonitor or hook script must never execute"
    );

    std::fs::remove_dir_all(dir).unwrap();
}
