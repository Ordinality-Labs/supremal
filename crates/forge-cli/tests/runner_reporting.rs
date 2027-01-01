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
fn report_uses_safe_git_command_and_does_not_run_hooks_or_leak_tokens() {
    let dir = std::env::temp_dir().join(format!("sup-runner-env-isolation-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mirror = dir.join("repo");
    std::fs::create_dir_all(&mirror).unwrap();

    let git = |args: &[&str]| {
        let output = Command::new("git")
            .args(args)
            .current_dir(&mirror)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "user.email", "test@example.invalid"]);
    std::fs::write(mirror.join("file.txt"), "hello\n").unwrap();
    git(&["add", "file.txt"]);
    git(&["commit", "-m", "initial"]);
    let commit = git(&["rev-parse", "--verify", "HEAD^{commit}"]);
    let tree = git(&["rev-parse", "--verify", "HEAD^{tree}"]);

    // Plant a hostile fsmonitor and hooksPath in the repository config.
    let marker = dir.join("pwned.txt");
    let hooks_dir = dir.join("evil-hooks");
    std::fs::create_dir_all(&hooks_dir).unwrap();
    let hostile_cmd = if cfg!(windows) {
        format!("cmd /C echo pwned > \"{}\"", marker.display())
    } else {
        format!("touch \"{}\"", marker.display())
    };
    git(&["config", "core.fsmonitor", &hostile_cmd]);
    git(&["config", "core.hooksPath", &hooks_dir.to_string_lossy()]);

    let target = dir.join("target.json");
    let result = dir.join("result.json");
    let db = dir.join("supremal.db");
    std::fs::write(
        &target,
        json!({
            "host": "forgejo",
            "repository": "owner/repo",
            "origin": "https://forge.example",
            "git_dir": mirror,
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

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sup"));
    cmd.args(["runner", "report"])
        .arg(&target)
        .arg(&result)
        .env("SUP_GITHUB_APP_JWT", "secret-github-jwt")
        .env("SUP_GITLAB_REPORT_TOKEN", "secret-gitlab-token")
        .env("SUP_FORGEJO_REPORT_TOKEN", "secret-forgejo-token");

    #[cfg(unix)]
    let capture_path = {
        use std::os::unix::fs::PermissionsExt;
        let real_git = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|p| p.join("git"))
            .find(|p| p.is_file())
            .expect("git executable on PATH");
        let shim_dir = dir.join("shim-bin");
        std::fs::create_dir_all(&shim_dir).unwrap();
        let capture = dir.join("git-capture.txt");
        let shim = shim_dir.join("git");
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\n{{ printf 'ARGS:%s\\n' \"$*\"; env; }} >> \"{}\"\nexec \"{}\" \"$@\"\n",
                capture.display(),
                real_git.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o700)).unwrap();
        let existing_path = std::env::var_os("PATH").unwrap_or_default();
        let new_path = std::env::join_paths(
            std::iter::once(shim_dir).chain(std::env::split_paths(&existing_path)),
        )
        .unwrap();
        cmd.env("PATH", new_path);
        capture
    };

    let _ = cmd.output().unwrap();

    assert!(
        !marker.exists(),
        "planted core.fsmonitor or hook must never execute"
    );

    #[cfg(unix)]
    {
        let captured = std::fs::read_to_string(&capture_path)
            .expect("runner_report::resolve should have invoked git");
        assert!(
            captured.contains("core.hooksPath=/dev/null"),
            "expected safe_git_command core.hooksPath protection in: {captured}"
        );
        assert!(
            captured.contains("core.fsmonitor=false"),
            "expected safe_git_command core.fsmonitor protection in: {captured}"
        );
        for leaked in [
            "SUP_GITHUB_APP_JWT",
            "SUP_GITLAB_REPORT_TOKEN",
            "SUP_FORGEJO_REPORT_TOKEN",
            "secret-github-jwt",
            "secret-gitlab-token",
            "secret-forgejo-token",
        ] {
            assert!(
                !captured.contains(leaked),
                "runner token {leaked} leaked into git child environment:\n{captured}"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}
