use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("supremal-vcs-cli-test-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sup() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sup"))
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_git_repo(dir: &Path) -> (String, String) {
    git(dir, &["init", "-b", "main"]);
    fs::write(dir.join("a.txt"), "base\n").unwrap();
    git(dir, &["add", "a.txt"]);
    git(
        dir,
        &[
            "commit",
            "-m",
            concat!(
                "base commit ",
                "ghp_",
                "123456789012345678901234567890123456"
            ),
        ],
    );
    let base = git(dir, &["rev-parse", "HEAD"]);
    fs::write(dir.join("a.txt"), "updated\n").unwrap();
    git(dir, &["add", "a.txt"]);
    git(dir, &["commit", "-m", "second commit"]);
    let head = git(dir, &["rev-parse", "HEAD"]);
    (base, head)
}

#[cfg(unix)]
fn mock_script(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../forge-git/tests")
        .join(name)
}

#[cfg(unix)]
fn write_python_wrapper(dir: &Path, bin_name: &str, script: &Path, scenario: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let wrapper = dir.join(bin_name);
    let body = format!(
        "#!/bin/sh\nexec python3 \"{}\" \"{}\" \"$@\"\n",
        script.display(),
        scenario
    );
    fs::write(&wrapper, body).unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    wrapper
}

#[test]
fn sup_vcs_queries_plain_git_read_only_and_leaves_repo_byte_identical() {
    let dir = TempDir::new();
    let (_base, head) = init_git_repo(dir.path());
    let head_before = fs::read(dir.path().join(".git/HEAD")).unwrap();
    let config_before = fs::read(dir.path().join(".git/config")).unwrap();
    let file_before = fs::read(dir.path().join("a.txt")).unwrap();
    let status_before = git(dir.path(), &["status", "--porcelain"]);

    // History JSON
    let out = sup()
        .args([
            "vcs",
            "history",
            &head,
            "--repo",
            dir.path().to_str().unwrap(),
            "--json",
        ])
        .env("SUP_ORD_BIN", "nonexistent-ord-bin")
        .env("SUP_JJ_BIN", "nonexistent-jj-bin")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["schema"], "ordinality.forge.v1");
    assert_eq!(json["ok"], true);
    assert_eq!(json["data"]["vcs"], "git");
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout_str.contains(concat!("ghp_", "123456789012345678901234567890123456")));

    // Agent runs, undo-explain, link-suggestions (both JSON and text)
    for sub in ["agent-runs", "undo-explain", "link-suggestions"] {
        let json_out = sup()
            .args(["vcs", sub, "--repo", dir.path().to_str().unwrap(), "--json"])
            .env("SUP_ORD_BIN", "nonexistent-ord-bin")
            .env("SUP_JJ_BIN", "nonexistent-jj-bin")
            .output()
            .unwrap();
        assert!(json_out.status.success(), "{sub} json failed");
        let parsed: Value = serde_json::from_slice(&json_out.stdout).unwrap();
        assert_eq!(parsed["schema"], "ordinality.forge.v1");
        assert_eq!(parsed["ok"], true);

        let text_out = sup()
            .args(["vcs", sub, "--repo", dir.path().to_str().unwrap()])
            .env("SUP_ORD_BIN", "nonexistent-ord-bin")
            .env("SUP_JJ_BIN", "nonexistent-jj-bin")
            .output()
            .unwrap();
        assert!(text_out.status.success(), "{sub} text failed");
    }

    // R7.5: checkout, HEAD, config, and status are byte-identical.
    assert_eq!(fs::read(dir.path().join(".git/HEAD")).unwrap(), head_before);
    assert_eq!(
        fs::read(dir.path().join(".git/config")).unwrap(),
        config_before
    );
    assert_eq!(fs::read(dir.path().join("a.txt")).unwrap(), file_before);
    assert_eq!(git(dir.path(), &["status", "--porcelain"]), status_before);
}

#[cfg(unix)]
#[test]
fn sup_vcs_and_packet_use_ordinality_adapter_and_preserve_manual_override() {
    let dir = TempDir::new();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    let (base, head) = init_git_repo(&repo);
    let ord_bin = write_python_wrapper(
        dir.path(),
        "mock-ord",
        &mock_script("mock_ord.py"),
        "colocated",
    );

    // sup vcs agent-runs
    let runs_out = sup()
        .args([
            "vcs",
            "agent-runs",
            "--repo",
            repo.to_str().unwrap(),
            "--json",
        ])
        .env("SUP_ORD_BIN", &ord_bin)
        .env("ORD_TEST_SCENARIO", "colocated")
        .env("SUP_JJ_BIN", "nonexistent-jj-bin")
        .output()
        .unwrap();
    assert!(
        runs_out.status.success(),
        "{}",
        String::from_utf8_lossy(&runs_out.stderr)
    );
    let runs_json: Value = serde_json::from_slice(&runs_out.stdout).unwrap();
    assert_eq!(runs_json["data"]["vcs"], "colocated_ordinality");
    assert_eq!(runs_json["data"]["runs"].as_array().unwrap().len(), 1);

    // sup vcs undo-explain (dry-run only)
    let undo_out = sup()
        .args([
            "vcs",
            "undo-explain",
            "--repo",
            repo.to_str().unwrap(),
            "--json",
        ])
        .env("SUP_ORD_BIN", &ord_bin)
        .env("ORD_TEST_SCENARIO", "colocated")
        .env("SUP_JJ_BIN", "nonexistent-jj-bin")
        .output()
        .unwrap();
    assert!(undo_out.status.success());
    let undo_json: Value = serde_json::from_slice(&undo_out.stdout).unwrap();
    assert_eq!(undo_json["data"]["supported"], true);
    assert_eq!(undo_json["data"]["explanation"]["dry_run"], true);
    assert_eq!(
        undo_json["data"]["explanation"]["not_reversible_published"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // sup packet --repo auto-populates ord_repair_package when conflict context is present.
    let input_path = dir.path().join("packet-input.json");
    fs::write(
        &input_path,
        serde_json::json!({
            "change": "pr-42",
            "revision": head,
            "base": base,
            "other_change": "pr-43"
        })
        .to_string(),
    )
    .unwrap();
    let pkt_out = sup()
        .args([
            "packet",
            "pr-42",
            "--input",
            input_path.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "--json",
        ])
        .env("SUP_ORD_BIN", &ord_bin)
        .env("ORD_TEST_SCENARIO", "colocated")
        .output()
        .unwrap();
    assert!(
        pkt_out.status.success(),
        "{}",
        String::from_utf8_lossy(&pkt_out.stderr)
    );
    let pkt_stdout = String::from_utf8_lossy(&pkt_out.stdout);
    let pkt_json: Value = serde_json::from_str(&pkt_stdout).unwrap();
    assert_eq!(
        pkt_json["data"]["conflict"]["ord_repair_package"]["schema"],
        "pqvcs/repair-package/v1"
    );
    assert!(!pkt_stdout.contains("ghp_mockSecretInPackage"));

    // Manual ord_repair_package in --input takes precedence over auto-population.
    let manual_input = dir.path().join("packet-manual.json");
    fs::write(
        &manual_input,
        serde_json::json!({
            "change": "pr-42",
            "revision": head,
            "base": base,
            "other_change": "pr-43",
            "ord_repair_package": {
                "schema": "pqvcs/repair-package/v1",
                "manual_marker": "preserved"
            }
        })
        .to_string(),
    )
    .unwrap();
    let manual_out = sup()
        .args([
            "packet",
            "pr-42",
            "--input",
            manual_input.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "--json",
        ])
        .env("SUP_ORD_BIN", &ord_bin)
        .env("ORD_TEST_SCENARIO", "colocated")
        .output()
        .unwrap();
    assert!(manual_out.status.success());
    let manual_stdout = String::from_utf8_lossy(&manual_out.stdout);
    assert!(manual_stdout.contains("preserved"), "{manual_stdout}");
}

#[cfg(unix)]
#[test]
fn sup_diff_and_refresh_work_on_standalone_jujutsu_and_surface_backend_losses() {
    let dir = TempDir::new();
    let jj_ws = dir.path().join("jj-ws");
    let backing_git = jj_ws.join(".jj/repo/store/git");
    fs::create_dir_all(&backing_git).unwrap();

    // Create a bare backing git repo with two commits inside .jj/repo/store/git.
    let seed = dir.path().join("seed");
    fs::create_dir(&seed).unwrap();
    let (base, head) = init_git_repo(&seed);
    git(&backing_git, &["init", "--bare"]);
    git(&seed, &["push", backing_git.to_str().unwrap(), "main"]);
    fs::write(
        jj_ws.join("jj-fixture.json"),
        serde_json::json!([base, head, head]).to_string(),
    )
    .unwrap();

    let jj_bin = write_python_wrapper(
        dir.path(),
        "mock-jj",
        &mock_script("mock_jj.py"),
        "standalone",
    );

    // sup diff on standalone JJ workspace succeeds and surfaces git_backend_losses.
    let diff_out = sup()
        .args([
            "diff",
            "--repo",
            jj_ws.to_str().unwrap(),
            "--base",
            &base,
            "--head",
            &head,
            "--json",
        ])
        .env("SUP_ORD_BIN", "nonexistent-ord-bin")
        .env("SUP_JJ_BIN", &jj_bin)
        .env("JJ_TEST_SCENARIO", "standalone")
        .env("JJ_TEST_GIT_DIR", backing_git.to_str().unwrap())
        .output()
        .unwrap();
    assert!(
        diff_out.status.success(),
        "sup diff failed: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff_json: Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(diff_json["ok"], true);
    let losses = diff_json["data"]["git_backend_losses"].as_array().unwrap();
    assert!(
        !losses.is_empty(),
        "expected git_backend_losses: {diff_json}"
    );

    // sup refresh on standalone JJ workspace succeeds and surfaces git_backend_losses.
    let data_dir = dir.path().join("supremal-data");
    fs::create_dir(&data_dir).unwrap();
    let refresh_out = sup()
        .args([
            "refresh",
            jj_ws.to_str().unwrap(),
            data_dir.to_str().unwrap(),
            &base,
            &head,
            "near",
            "no-incident",
        ])
        .env("SUP_ORD_BIN", "nonexistent-ord-bin")
        .env("SUP_JJ_BIN", &jj_bin)
        .output()
        .unwrap();
    assert!(
        refresh_out.status.success(),
        "sup refresh failed: {}",
        String::from_utf8_lossy(&refresh_out.stderr)
    );
    let refresh_json: Value = serde_json::from_slice(&refresh_out.stdout).unwrap();
    assert_eq!(refresh_json["ok"], true);
    let refresh_losses = refresh_json["data"]["git_backend_losses"]
        .as_array()
        .unwrap();
    assert!(
        !refresh_losses.is_empty(),
        "expected git_backend_losses on refresh: {refresh_json}"
    );
}
