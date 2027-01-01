use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "sup-{prefix}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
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

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn init_creates_store_and_starter_config_so_doctor_and_stop_succeed() {
    let root = TempDir::new("init-e2e");
    git(&root.0, &["init", "-b", "main"]);

    // Before init, doctor reports store not initialized.
    let pre = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&root.0)
        .env_remove("SUP_STORE_PATH")
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(pre.status.success());
    let pre_json: Value = serde_json::from_slice(&pre.stdout).unwrap();
    let pre_store = pre_json["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "store")
        .unwrap();
    assert_eq!(pre_store["status"], "warning");
    assert_eq!(pre_store["value"], "not_initialized");

    // Run sup init.
    let init = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&root.0)
        .env_remove("SUP_STORE_PATH")
        .args(["init", "--json"])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_json: Value = serde_json::from_slice(&init.stdout).unwrap();
    assert_eq!(init_json["ok"], true);
    assert_eq!(init_json["data"]["store_created"], true);
    assert_eq!(init_json["data"]["config_created"], true);
    assert!(root.0.join(".supremal/supremal.db").is_file());
    assert!(root.0.join(".supremal.json").is_file());

    // Customizing .supremal.json must not be overwritten by a second sup init.
    let custom_config =
        r#"{"derived_files":[],"trunk_checks":[{"name":"lint","run":["{tool}/lint"]}]}"#;
    fs::write(root.0.join(".supremal.json"), custom_config).unwrap();
    let init_again = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&root.0)
        .env_remove("SUP_STORE_PATH")
        .args(["init", "--json"])
        .output()
        .unwrap();
    assert!(init_again.status.success());
    let init_again_json: Value = serde_json::from_slice(&init_again.stdout).unwrap();
    assert_eq!(init_again_json["data"]["store_created"], false);
    assert_eq!(init_again_json["data"]["config_created"], false);
    assert_eq!(
        fs::read_to_string(root.0.join(".supremal.json")).unwrap(),
        custom_config
    );

    // Doctor now reports store and repo_config ok, with no hardcoded "run sup init to configure a repository".
    let post = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&root.0)
        .env_remove("SUP_STORE_PATH")
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(post.status.success());
    let post_text = String::from_utf8(post.stdout).unwrap();
    assert!(!post_text.contains("run sup init to configure a repository"));
    let post_json: Value = serde_json::from_str(&post_text).unwrap();
    let findings = post_json["data"]["findings"].as_array().unwrap();
    let store_finding = findings.iter().find(|f| f["check"] == "store").unwrap();
    assert_eq!(store_finding["status"], "ok");
    let config_finding = findings
        .iter()
        .find(|f| f["check"] == "repo_config")
        .unwrap();
    assert_eq!(config_finding["status"], "ok");

    // sup stop immediately succeeds against the initialized store.
    let stop = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&root.0)
        .env_remove("SUP_STORE_PATH")
        .args(["stop", "--json"])
        .output()
        .unwrap();
    assert!(
        stop.status.success(),
        "{}",
        String::from_utf8_lossy(&stop.stderr)
    );
    let stop_json: Value = serde_json::from_slice(&stop.stdout).unwrap();
    assert_eq!(stop_json["data"]["stopped"], true);
}

#[test]
fn sup_store_path_prevents_default_store_creation_across_commands() {
    let workdir = TempDir::new("store-env-cwd");
    let custom_dir = TempDir::new("store-env-db");
    let custom_db = custom_dir.0.join("custom.db");

    git(&workdir.0, &["init", "-b", "main"]);
    git(&workdir.0, &["config", "user.name", "Test"]);
    git(
        &workdir.0,
        &["config", "user.email", "test@example.invalid"],
    );
    git(&workdir.0, &["commit", "--allow-empty", "-m", "Base"]);

    for args in [
        &["init", "--json"][..],
        &["claims", "--json"][..],
        &["budget", "list", "--json"][..],
        &["runner", "list", "--json"][..],
        &["result", "reuse-log", "--json"][..],
        &["rehearse", "--repo", ".", "--json"][..],
        &["stop", "--json"][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&workdir.0)
            .env("SUP_STORE_PATH", &custom_db)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "command {:?} failed: stdout={}, stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    assert!(custom_db.is_file(), "expected custom SUP_STORE_PATH db");
    assert!(
        !workdir.0.join(".supremal/supremal.db").exists(),
        "must not create default .supremal/supremal.db when SUP_STORE_PATH is set"
    );
}

#[test]
fn help_exits_zero_and_readme_covers_every_registered_command() {
    let help = Command::new(env!("CARGO_BIN_EXE_sup"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(help.stderr.is_empty());
    let help_text = String::from_utf8(help.stdout).unwrap();

    let short_help = Command::new(env!("CARGO_BIN_EXE_sup"))
        .arg("-h")
        .output()
        .unwrap();
    assert!(short_help.status.success());
    assert_eq!(String::from_utf8(short_help.stdout).unwrap(), help_text);

    let bare = Command::new(env!("CARGO_BIN_EXE_sup")).output().unwrap();
    assert!(bare.status.success());
    assert_eq!(String::from_utf8(bare.stdout).unwrap(), help_text);

    // Extract registered command names from indented lines in help output (`  <name>   <summary>`).
    let mut commands = Vec::new();
    for line in help_text.lines() {
        if let Some(rest) = line.strip_prefix("  ")
            && !rest.starts_with("sup ")
            && !rest.starts_with("Store-backed")
            && let Some(name) = rest.split_whitespace().next()
        {
            commands.push(name.to_owned());
        }
    }
    assert!(
        commands.len() >= 35,
        "expected at least 35 registered commands, found {}: {:?}",
        commands.len(),
        commands
    );

    let readme_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md");
    let readme = fs::read_to_string(&readme_path).expect("read README.md");

    for cmd in &commands {
        assert!(
            readme.contains(&format!("`sup {cmd}`")),
            "README.md is missing documentation for `sup {cmd}`"
        );
        let cmd_help = Command::new(env!("CARGO_BIN_EXE_sup"))
            .args([cmd.as_str(), "--help"])
            .output()
            .unwrap();
        assert!(
            cmd_help.status.success(),
            "`sup {cmd} --help` exited {:?}",
            cmd_help.status.code()
        );
        assert!(
            String::from_utf8_lossy(&cmd_help.stdout).contains(&format!("sup {cmd}")),
            "`sup {cmd} --help` did not show usage for {cmd}"
        );
    }
}

#[test]
fn diff_json_handles_broken_pipe_without_panic() {
    let repo = TempDir::new("broken-pipe");
    git(&repo.0, &["init", "-b", "main"]);
    git(&repo.0, &["config", "user.name", "Test"]);
    git(&repo.0, &["config", "user.email", "test@example.invalid"]);
    fs::write(repo.0.join("big.txt"), "line\n".repeat(10_000)).unwrap();
    git(&repo.0, &["add", "big.txt"]);
    git(&repo.0, &["commit", "-m", "Base"]);
    fs::write(repo.0.join("big.txt"), "changed\n".repeat(10_000)).unwrap();
    git(&repo.0, &["commit", "-am", "Change"]);

    let mut child = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "diff",
            "--repo",
            repo.0.to_str().unwrap(),
            "--base",
            "HEAD~1",
            "--head",
            "HEAD",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Read 1 byte and drop stdout immediately to trigger BrokenPipe in the child.
    let mut stdout = child.stdout.take().unwrap();
    let mut byte = [0u8; 1];
    let _ = stdout.read(&mut byte);
    drop(stdout);

    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("panicked"),
        "sup diff --json panicked on broken pipe: {stderr}"
    );
    assert!(
        output.status.success(),
        "expected clean exit 0 on broken pipe, got {:?} (stderr: {stderr})",
        output.status.code()
    );
}

#[test]
fn rehearse_fresh_clone_hints_by_default_and_evaluates_with_include_remotes() {
    let origin = TempDir::new("rehearse-origin");
    git(&origin.0, &["init", "-b", "main"]);
    git(&origin.0, &["config", "user.name", "Test"]);
    git(&origin.0, &["config", "user.email", "test@example.invalid"]);
    fs::write(origin.0.join("shared.txt"), "base\n").unwrap();
    git(&origin.0, &["add", "shared.txt"]);
    git(&origin.0, &["commit", "-m", "Base"]);

    for (branch, content) in [("feat-a", "alpha\n"), ("feat-b", "beta\n")] {
        git(&origin.0, &["checkout", "-b", branch, "main"]);
        fs::write(origin.0.join("shared.txt"), content).unwrap();
        git(&origin.0, &["commit", "-am", branch]);
    }
    git(&origin.0, &["checkout", "main"]);

    let clone_parent = TempDir::new("rehearse-clone");
    let clone_dir = clone_parent.0.join("fresh");
    git(
        &clone_parent.0,
        &[
            "clone",
            origin.0.to_str().unwrap(),
            clone_dir.to_str().unwrap(),
        ],
    );

    // Default run: 0 local feature branches, prints hint about remote-tracking branches.
    let default_text = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env_remove("SUP_STORE_PATH")
        .args(["rehearse", "--repo", clone_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(default_text.status.success());
    let stdout = String::from_utf8(default_text.stdout).unwrap();
    assert!(stdout.contains("Checked 0/0 heads"), "stdout: {stdout}");
    assert!(stdout.contains("--include-remotes"), "stdout: {stdout}");

    let default_json = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env_remove("SUP_STORE_PATH")
        .args(["rehearse", "--repo", clone_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(default_json.status.success());
    let default_val: Value = serde_json::from_slice(&default_json.stdout).unwrap();
    assert_eq!(default_val["data"]["coverage"]["heads_total"], 0);
    assert_eq!(default_val["data"]["remote_heads_available"], 2);

    // With --include-remotes: evaluates both remote branches and detects conflict between them.
    let remote_json = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env_remove("SUP_STORE_PATH")
        .args([
            "rehearse",
            "--repo",
            clone_dir.to_str().unwrap(),
            "--include-remotes",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(remote_json.status.success());
    let remote_val: Value = serde_json::from_slice(&remote_json.stdout).unwrap();
    assert_eq!(remote_val["data"]["coverage"]["heads_total"], 2);
    assert_eq!(remote_val["data"]["coverage"]["heads_checked"], 2);
    assert_eq!(remote_val["data"]["status"], "conflicts");

    // With --remote origin: also evaluates both remote branches.
    let filtered_json = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env_remove("SUP_STORE_PATH")
        .args([
            "rehearse",
            "--repo",
            clone_dir.to_str().unwrap(),
            "--remote",
            "origin",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(filtered_json.status.success());
    let filtered_val: Value = serde_json::from_slice(&filtered_json.stdout).unwrap();
    assert_eq!(filtered_val["data"]["coverage"]["heads_total"], 2);
}
