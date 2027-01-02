use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_git::ManagedMirror;
use serde_json::Value;

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "sup-offline-mirror-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }

    fn init_repo(&self, name: &str) -> PathBuf {
        let repo = self.0.join(name);
        fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-b", "main", "--object-format=sha1"]);
        git(&repo, &["config", "user.name", "Fixture"]);
        git(&repo, &["config", "user.email", "fixture@example.invalid"]);
        fs::write(repo.join("file.txt"), "one\ntwo\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "initial"]);
        fs::write(repo.join("file.txt"), "one\nchanged\n").unwrap();
        git(&repo, &["commit", "-am", "second"]);
        repo
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = set_writable_recursive(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn sup(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .unwrap()
}

fn parse_envelope(output: Output, expected_exit: i32, expected_command: &str) -> Value {
    assert_eq!(
        output.status.code(),
        Some(expected_exit),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema"], "ordinality.forge.v1");
    assert_eq!(value["command"], expected_command);
    assert_eq!(value["ok"], expected_exit == 0);
    value["data"].clone()
}

#[cfg(unix)]
fn set_readonly_recursive(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if path.is_dir() {
        for entry in fs::read_dir(path)? {
            set_readonly_recursive(&entry?.path())?;
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o555))?;
    } else {
        fs::set_permissions(path, fs::Permissions::from_mode(0o444))?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_writable_recursive(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if path.is_dir() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        for entry in fs::read_dir(path)? {
            set_writable_recursive(&entry?.path())?;
        }
    } else if path.exists() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

#[test]
fn browse_managed_mirror_emits_refresh_age_and_preserves_repo_mode() {
    let sandbox = Sandbox::new("browse");
    let repo = sandbox.init_repo("source");
    let data_dir = sandbox.0.join("data");
    let synced = ManagedMirror::ensure_from_local(&data_dir, "demo", &repo).unwrap();
    let expected_ts = synced.last_refreshed_at_ms().unwrap();

    // Remove lock and auxiliary dirs to verify browse never recreates them.
    let setup_lock = synced.mirror_dir().with_extension("setup.lock");
    let _ = fs::remove_file(&setup_lock);
    fs::remove_dir_all(synced.worktrees_dir()).unwrap();
    fs::remove_dir_all(synced.scratch_dir()).unwrap();

    let data_str = data_dir.to_str().unwrap();
    let repo_str = repo.to_str().unwrap();

    let tree = parse_envelope(
        sup(&[
            "browse",
            "tree",
            "--data-dir",
            data_str,
            "--mirror-id",
            "demo",
            "--json",
        ]),
        0,
        "browse tree",
    );
    assert_eq!(tree["mirror_last_refreshed_at_ms"], expected_ts);
    assert!(tree["mirror_refresh_age_ms"].as_u64().is_some());
    assert!(!setup_lock.exists());
    assert!(!synced.worktrees_dir().exists());
    assert!(!synced.scratch_dir().exists());

    let file = parse_envelope(
        sup(&[
            "browse",
            "file",
            "--data-dir",
            data_str,
            "--mirror-id",
            "demo",
            "--path",
            "file.txt",
            "--json",
        ]),
        0,
        "browse file",
    );
    assert_eq!(file["content"], "one\nchanged\n");
    assert_eq!(file["mirror_last_refreshed_at_ms"], expected_ts);
    assert!(file["mirror_refresh_age_ms"].as_u64().is_some());

    let history = parse_envelope(
        sup(&[
            "browse",
            "history",
            "--data-dir",
            data_str,
            "--mirror-id",
            "demo",
            "--path",
            "file.txt",
            "--json",
        ]),
        0,
        "browse history",
    );
    assert_eq!(history["commits"][0]["subject"], "second");
    assert_eq!(history["mirror_last_refreshed_at_ms"], expected_ts);
    assert!(history["mirror_refresh_age_ms"].as_u64().is_some());

    let blame = parse_envelope(
        sup(&[
            "browse",
            "blame",
            "--data-dir",
            data_str,
            "--mirror-id",
            "demo",
            "--path",
            "file.txt",
            "--json",
        ]),
        0,
        "browse blame",
    );
    assert_eq!(blame["lines"][1]["text"], "changed");
    assert_eq!(blame["mirror_last_refreshed_at_ms"], expected_ts);
    assert!(blame["mirror_refresh_age_ms"].as_u64().is_some());

    // Raw --repo mode continues to omit mirror age fields.
    let raw_tree = parse_envelope(
        sup(&["browse", "tree", "--repo", repo_str, "--json"]),
        0,
        "browse tree",
    );
    assert!(raw_tree.get("mirror_last_refreshed_at_ms").is_none());
    assert!(raw_tree.get("mirror_refresh_age_ms").is_none());
}

#[test]
fn diff_managed_mirror_emits_refresh_age_in_json_and_summary_and_preserves_repo_mode() {
    let sandbox = Sandbox::new("diff");
    let repo = sandbox.init_repo("source");
    let data_dir = sandbox.0.join("data");
    let synced = ManagedMirror::ensure_from_local(&data_dir, "demo", &repo).unwrap();
    let expected_ts = synced.last_refreshed_at_ms().unwrap();

    let setup_lock = synced.mirror_dir().with_extension("setup.lock");
    let _ = fs::remove_file(&setup_lock);

    let data_str = data_dir.to_str().unwrap();
    let repo_str = repo.to_str().unwrap();

    let diff_json = parse_envelope(
        sup(&[
            "diff",
            "--data-dir",
            data_str,
            "--mirror-id",
            "demo",
            "--base",
            "HEAD~",
            "--head",
            "HEAD",
            "--json",
        ]),
        0,
        "diff",
    );
    assert_eq!(diff_json["total_files"], 1);
    assert_eq!(diff_json["mirror_last_refreshed_at_ms"], expected_ts);
    assert!(diff_json["mirror_refresh_age_ms"].as_u64().is_some());
    assert!(!setup_lock.exists());

    let diff_text = sup(&[
        "diff",
        "--data-dir",
        data_str,
        "--mirror-id",
        "demo",
        "--base",
        "HEAD~",
        "--head",
        "HEAD",
    ]);
    assert!(diff_text.status.success());
    let stdout = String::from_utf8(diff_text.stdout).unwrap();
    assert!(stdout.contains(&format!("Mirror last refreshed: {expected_ts} ms (age:")));
    assert!(stdout.contains("1 files, +1"));

    let unchanged_text = sup(&[
        "diff",
        "--data-dir",
        data_str,
        "--mirror-id",
        "demo",
        "--base",
        "HEAD~",
        "--head",
        "HEAD",
        "--since-base",
        "HEAD~",
        "--since-head",
        "HEAD",
    ]);
    assert!(unchanged_text.status.success());
    let unchanged_stdout = String::from_utf8(unchanged_text.stdout).unwrap();
    assert!(unchanged_stdout.contains(&format!("Mirror last refreshed: {expected_ts} ms (age:")));
    assert!(unchanged_stdout.contains("Nothing changed since last review"));

    // Raw --repo mode continues to omit mirror age fields.
    let raw_diff = parse_envelope(
        sup(&[
            "diff", "--repo", repo_str, "--base", "HEAD~", "--head", "HEAD", "--json",
        ]),
        0,
        "diff",
    );
    assert!(raw_diff.get("mirror_last_refreshed_at_ms").is_none());
    assert!(raw_diff.get("mirror_refresh_age_ms").is_none());
}

#[test]
fn refresh_online_and_offline_emit_refresh_age_without_fetching_or_locking() {
    let sandbox = Sandbox::new("refresh");
    let repo = sandbox.init_repo("source");
    git(&repo, &["checkout", "-b", "conflicting", "HEAD~"]);
    fs::write(repo.join("file.txt"), "one\nbranch\n").unwrap();
    git(&repo, &["commit", "-am", "branch change"]);
    git(&repo, &["switch", "main"]);

    let data_dir = sandbox.0.join("data");
    let repo_str = repo.to_str().unwrap();
    let data_str = data_dir.to_str().unwrap();

    // Online refresh syncs the mirror and emits refresh age metadata.
    let online = parse_envelope(
        sup(&[
            "refresh",
            repo_str,
            data_str,
            "main",
            "conflicting",
            "near",
            "no-incident",
        ]),
        0,
        "refresh",
    );
    assert_eq!(online["status"], "agent_packet");
    assert_eq!(
        online["untrusted_conflict_paths"],
        serde_json::json!(["file.txt"])
    );
    assert!(online["mirror_last_refreshed_at_ms"].as_u64().unwrap() > 0);
    assert!(online["mirror_refresh_age_ms"].as_u64().is_some());

    // Backdate the recorded timestamp and remove setup.lock.
    let mirror_dir = data_dir.join("mirrors").join("refresh.git");
    let setup_lock = mirror_dir.with_extension("setup.lock");
    let _ = fs::remove_file(&setup_lock);
    fs::write(mirror_dir.join("supremal-last-refreshed-at-ms"), "1000\n").unwrap();

    // Offline refresh succeeds without acquiring setup.lock or touching source repo.
    let missing_repo = sandbox.0.join("nonexistent-repo");
    let offline_conflict = parse_envelope(
        sup(&[
            "refresh",
            "--offline",
            missing_repo.to_str().unwrap(),
            data_str,
            "main",
            "conflicting",
            "near",
            "no-incident",
        ]),
        0,
        "refresh",
    );
    assert_eq!(offline_conflict["status"], "agent_packet");
    assert_eq!(
        offline_conflict["untrusted_conflict_paths"],
        serde_json::json!(["file.txt"])
    );
    assert_eq!(offline_conflict["mirror_last_refreshed_at_ms"], 1000);
    assert!(offline_conflict["mirror_refresh_age_ms"].as_u64().unwrap() > 0);
    assert!(
        !setup_lock.exists(),
        "offline refresh must not acquire setup.lock"
    );

    // Offline refresh also works without passing a REPO positional argument and on avoided paths.
    let offline_avoided = parse_envelope(
        sup(&[
            "refresh",
            "--offline",
            data_str,
            "main",
            "conflicting",
            "waiting",
            "no-incident",
        ]),
        0,
        "refresh",
    );
    assert_eq!(offline_avoided["status"], "avoided");
    assert_eq!(offline_avoided["mirror_last_refreshed_at_ms"], 1000);
    assert!(offline_avoided["mirror_refresh_age_ms"].as_u64().unwrap() > 0);
    assert!(!setup_lock.exists());
}

#[cfg(unix)]
#[test]
fn read_only_mirrors_work_for_browse_diff_and_refresh_offline() {
    let sandbox = Sandbox::new("readonly");
    let repo = sandbox.init_repo("source");
    let browse_data = sandbox.0.join("browse-data");
    let synced_browse = ManagedMirror::ensure_from_local(&browse_data, "demo", &repo).unwrap();
    let _ = fs::remove_file(synced_browse.mirror_dir().with_extension("setup.lock"));
    set_readonly_recursive(&browse_data).unwrap();

    let browse_data_str = browse_data.to_str().unwrap();
    let tree = parse_envelope(
        sup(&[
            "browse",
            "tree",
            "--data-dir",
            browse_data_str,
            "--mirror-id",
            "demo",
            "--json",
        ]),
        0,
        "browse tree",
    );
    assert!(tree["mirror_last_refreshed_at_ms"].as_u64().is_some());

    let diff = parse_envelope(
        sup(&[
            "diff",
            "--data-dir",
            browse_data_str,
            "--mirror-id",
            "demo",
            "--base",
            "HEAD~",
            "--head",
            "HEAD",
            "--json",
        ]),
        0,
        "diff",
    );
    assert_eq!(diff["total_files"], 1);
    assert!(diff["mirror_last_refreshed_at_ms"].as_u64().is_some());

    // For refresh --offline, mirror_dir can be read-only while data_dir allows scratch writes.
    let refresh_data = sandbox.0.join("refresh-data");
    let synced_refresh = ManagedMirror::ensure_from_local(&refresh_data, "refresh", &repo).unwrap();
    let setup_lock = synced_refresh.mirror_dir().with_extension("setup.lock");
    let _ = fs::remove_file(&setup_lock);
    set_readonly_recursive(synced_refresh.mirror_dir()).unwrap();

    let refresh_data_str = refresh_data.to_str().unwrap();
    let refresh = parse_envelope(
        sup(&[
            "refresh",
            "--offline",
            refresh_data_str,
            "main",
            "HEAD",
            "near",
            "no-incident",
        ]),
        0,
        "refresh",
    );
    assert_eq!(refresh["status"], "avoided");
    assert_eq!(refresh["reason"], "clean_text_merge");
    assert!(refresh["mirror_last_refreshed_at_ms"].as_u64().is_some());
    assert!(refresh["mirror_refresh_age_ms"].as_u64().is_some());
    assert!(!setup_lock.exists());
}

#[test]
fn missing_and_legacy_mirrors_and_conflicting_flags_behave_cleanly() {
    let sandbox = Sandbox::new("edge-cases");
    let repo = sandbox.init_repo("source");
    let repo_str = repo.to_str().unwrap();

    // Missing mirrors surface redacted MirrorNotFound errors without creating directories.
    let secret = concat!("ghp_", "offlineMirrorSecretToken0123456789");
    let missing_data = sandbox.0.join(format!("missing-{secret}"));
    let missing_str = missing_data.to_str().unwrap();

    let browse_missing = parse_envelope(
        sup(&[
            "browse",
            "tree",
            "--data-dir",
            missing_str,
            "--mirror-id",
            "nope",
            "--json",
        ]),
        1,
        "browse tree",
    );
    let browse_err = browse_missing["error"].as_str().unwrap();
    assert!(browse_err.contains("managed mirror not found"));
    assert!(!browse_err.contains(secret));
    assert!(!missing_data.exists());

    let diff_missing = parse_envelope(
        sup(&[
            "diff",
            "--data-dir",
            missing_str,
            "--mirror-id",
            "nope",
            "--base",
            "HEAD~",
            "--head",
            "HEAD",
            "--json",
        ]),
        1,
        "diff",
    );
    let diff_err = diff_missing["error"].as_str().unwrap();
    assert!(diff_err.contains("managed mirror not found"));
    assert!(!diff_err.contains(secret));
    assert!(!missing_data.exists());

    let refresh_missing = parse_envelope(
        sup(&[
            "refresh",
            "--offline",
            missing_str,
            "main",
            "HEAD",
            "near",
            "no-incident",
        ]),
        1,
        "refresh",
    );
    assert_eq!(refresh_missing["status"], "error");
    let refresh_err = refresh_missing["detail"].as_str().unwrap();
    assert!(refresh_err.contains("managed mirror not found"));
    assert!(!refresh_err.contains(secret));
    assert!(!missing_data.exists());

    // Legacy mirrors without supremal-last-refreshed-at-ms return null for both age fields.
    let legacy_data = sandbox.0.join("legacy-data");
    let legacy_mirror = ManagedMirror::ensure_from_local(&legacy_data, "refresh", &repo).unwrap();
    fs::remove_file(
        legacy_mirror
            .mirror_dir()
            .join("supremal-last-refreshed-at-ms"),
    )
    .unwrap();
    let legacy_str = legacy_data.to_str().unwrap();

    let browse_legacy = parse_envelope(
        sup(&[
            "browse",
            "tree",
            "--data-dir",
            legacy_str,
            "--mirror-id",
            "refresh",
            "--json",
        ]),
        0,
        "browse tree",
    );
    assert!(browse_legacy["mirror_last_refreshed_at_ms"].is_null());
    assert!(browse_legacy["mirror_refresh_age_ms"].is_null());

    let diff_legacy = parse_envelope(
        sup(&[
            "diff",
            "--data-dir",
            legacy_str,
            "--mirror-id",
            "refresh",
            "--base",
            "HEAD~",
            "--head",
            "HEAD",
            "--json",
        ]),
        0,
        "diff",
    );
    assert!(diff_legacy["mirror_last_refreshed_at_ms"].is_null());
    assert!(diff_legacy["mirror_refresh_age_ms"].is_null());

    let diff_legacy_text = sup(&[
        "diff",
        "--data-dir",
        legacy_str,
        "--mirror-id",
        "refresh",
        "--base",
        "HEAD~",
        "--head",
        "HEAD",
    ]);
    assert!(diff_legacy_text.status.success());
    assert!(
        String::from_utf8(diff_legacy_text.stdout)
            .unwrap()
            .contains("Mirror last refreshed: unknown (age: unknown)")
    );

    let refresh_legacy = parse_envelope(
        sup(&[
            "refresh",
            "--offline",
            legacy_str,
            "main",
            "HEAD",
            "waiting",
            "no-incident",
        ]),
        0,
        "refresh",
    );
    assert_eq!(refresh_legacy["status"], "avoided");
    assert!(refresh_legacy["mirror_last_refreshed_at_ms"].is_null());
    assert!(refresh_legacy["mirror_refresh_age_ms"].is_null());

    // Conflicting --repo with --data-dir/--mirror-id and partial combinations exit with EXIT_USAGE (64).
    for args in [
        vec![
            "browse",
            "tree",
            "--repo",
            repo_str,
            "--data-dir",
            legacy_str,
        ],
        vec![
            "browse",
            "tree",
            "--repo",
            repo_str,
            "--mirror-id",
            "refresh",
        ],
        vec![
            "browse",
            "tree",
            "--repo",
            repo_str,
            "--data-dir",
            legacy_str,
            "--mirror-id",
            "refresh",
        ],
        vec!["browse", "tree", "--data-dir", legacy_str],
        vec!["browse", "tree", "--mirror-id", "refresh"],
        vec!["browse", "tree"],
        vec![
            "diff",
            "--repo",
            repo_str,
            "--data-dir",
            legacy_str,
            "--base",
            "HEAD~",
            "--head",
            "HEAD",
        ],
        vec![
            "diff",
            "--repo",
            repo_str,
            "--mirror-id",
            "refresh",
            "--base",
            "HEAD~",
            "--head",
            "HEAD",
        ],
        vec![
            "diff",
            "--repo",
            repo_str,
            "--data-dir",
            legacy_str,
            "--mirror-id",
            "refresh",
            "--base",
            "HEAD~",
            "--head",
            "HEAD",
        ],
        vec![
            "diff",
            "--data-dir",
            legacy_str,
            "--base",
            "HEAD~",
            "--head",
            "HEAD",
        ],
        vec![
            "diff",
            "--mirror-id",
            "refresh",
            "--base",
            "HEAD~",
            "--head",
            "HEAD",
        ],
        vec!["diff", "--base", "HEAD~", "--head", "HEAD"],
        vec![
            "refresh",
            "--offline",
            "--offline",
            legacy_str,
            "main",
            "HEAD",
            "near",
            "no-incident",
        ],
        vec![
            "refresh",
            "--unknown",
            legacy_str,
            "main",
            "HEAD",
            "near",
            "no-incident",
        ],
    ] {
        let out = sup(&args);
        assert_eq!(
            out.status.code(),
            Some(64),
            "expected EXIT_USAGE for {args:?}, got {:?}",
            out.status.code()
        );
    }
}
