use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_store::export::{
    ExportOptions, ExportSource, export_bundle, restore_bundle, verify_bundle,
};
use forge_store::roles::{GitDataStore, GitObjectKind};
use forge_store::{BareGitDataStore, SqliteStore};

static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sup-store-git-hardening-{label}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_hostile_script(dir: &Path, marker: &Path) -> String {
    if cfg!(windows) {
        let script = dir.join("hostile.cmd");
        fs::write(
            &script,
            format!("@echo pwned > \"{}\"\r\n@exit /b 1\r\n", marker.display()),
        )
        .unwrap();
        script.to_string_lossy().into_owned()
    } else {
        let script = dir.join("hostile.sh");
        fs::write(
            &script,
            format!("#!/bin/sh\necho pwned > \"{}\"\nexit 1\n", marker.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        script.to_string_lossy().into_owned()
    }
}

#[test]
fn bare_git_store_and_bundle_export_restore_resist_hostile_repo_and_git_env() {
    let temp = TempDir::new("parent");
    let decoy = temp.0.join("decoy.git");
    let init = Command::new("git")
        .args(["init", "--bare", "--"])
        .arg(&decoy)
        .output()
        .unwrap();
    assert!(init.status.success(), "{init:?}");

    let marker = temp.0.join("hostile-executed");
    let hostile_cmd = write_hostile_script(&temp.0, &marker);

    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "bare_git_store_and_bundle_export_restore_child",
            "--ignored",
        ])
        .env("SUP_TEST_ROOT", &temp.0)
        .env("SUP_TEST_HOSTILE_CMD", &hostile_cmd)
        .env("GIT_DIR", &decoy)
        .env("GIT_WORK_TREE", &temp.0)
        .env(
            "GIT_CONFIG_PARAMETERS",
            format!("'core.fsmonitor={hostile_cmd}' 'core.bare=false'"),
        )
        .output()
        .unwrap();

    assert!(
        child.status.success(),
        "child process failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(
        !marker.exists(),
        "hostile core.fsmonitor or hook script must never execute"
    );
}

#[test]
#[ignore = "child process helper for bare_git_store_and_bundle_export_restore_resist_hostile_repo_and_git_env"]
fn bare_git_store_and_bundle_export_restore_child() {
    let root = PathBuf::from(std::env::var_os("SUP_TEST_ROOT").unwrap());
    let hostile_cmd = std::env::var("SUP_TEST_HOSTILE_CMD").unwrap();

    let source_root = root.join("source");
    let git_dir = source_root.join("git");
    fs::create_dir_all(&source_root).unwrap();
    let db_path = source_root.join("supremal.db");
    let _db = SqliteStore::open(&db_path).unwrap();

    let store = BareGitDataStore::open(&git_dir).unwrap();

    // Inject hostile repo-local config (core.fsmonitor and core.hooksPath) into the bare repo.
    let hooks_dir = root.join("hostile-hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let config_path = git_dir.join("config");
    let mut config_text = fs::read_to_string(&config_path).unwrap();
    config_text.push_str(&format!(
        "\n[core]\n\tfsmonitor = {}\n\thooksPath = {}\n",
        hostile_cmd.replace('\\', "/"),
        hooks_dir.to_string_lossy().replace('\\', "/"),
    ));
    fs::write(&config_path, config_text).unwrap();

    // Exercise BareGitDataStore operations under hostile repo config and poisoned GIT_* env.
    let blob_id = store
        .write_object(GitObjectKind::Blob, b"durable payload\n")
        .unwrap();
    let read_back = store.read_object(&blob_id).unwrap();
    assert_eq!(read_back.kind, GitObjectKind::Blob);
    assert_eq!(read_back.bytes, b"durable payload\n");

    // Build a valid tree + commit so bundle export/restore has a real commit ref.
    let tree_entry = [b"100644 file.txt\0".as_slice(), &decode_hex(&blob_id)].concat();
    let tree_id = store
        .write_object(GitObjectKind::Tree, &tree_entry)
        .unwrap();
    let commit_body = format!(
        "tree {tree_id}\nauthor Test <test@example.com> 1700000000 +0000\ncommitter Test <test@example.com> 1700000000 +0000\n\nhardening test commit\n"
    );
    let commit_id = store
        .write_object(GitObjectKind::Commit, commit_body.as_bytes())
        .unwrap();
    store
        .update_ref_if_expected("refs/heads/main", None, &commit_id)
        .unwrap();
    assert_eq!(
        store.read_ref("refs/heads/main").unwrap().as_deref(),
        Some(commit_id.as_str())
    );
    let refs = store.list_refs().unwrap();
    assert_eq!(
        refs,
        vec![("refs/heads/main".to_owned(), commit_id.clone())]
    );

    // Exercise bundle export, verification, and restore under the same poisoned GIT_* env.
    let bundle_dir = root.join("bundle");
    export_bundle(
        &ExportSource::from_data_root(&source_root),
        &bundle_dir,
        ExportOptions {
            exported_at_ms: 1_700_000_000_000,
        },
    )
    .unwrap();

    let manifest = verify_bundle(&bundle_dir).unwrap();
    assert_eq!(manifest.git_repositories.len(), 1);
    assert_eq!(manifest.git_repositories[0].ref_count, 1);

    let restored_root = root.join("restored");
    let restore = restore_bundle(&bundle_dir, &restored_root).unwrap();
    assert_eq!(restore.inventory.git_refs, 1);

    let restored_store = BareGitDataStore::open(restored_root.join("git")).unwrap();
    assert_eq!(
        restored_store
            .read_ref("refs/heads/main")
            .unwrap()
            .as_deref(),
        Some(commit_id.as_str())
    );
    assert_eq!(
        restored_store.read_object(&blob_id).unwrap().bytes,
        b"durable payload\n"
    );
}

fn decode_hex(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
