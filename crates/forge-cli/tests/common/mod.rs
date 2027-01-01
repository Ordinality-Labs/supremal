#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

const HOSTILE_HOOKS: &[&str] = &[
    "post-checkout",
    "pre-commit",
    "post-commit",
    "post-merge",
    "pre-push",
    "reference-transaction",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    Dir { mode: Option<u32> },
    File { bytes: Vec<u8>, mode: Option<u32> },
    Symlink { target: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    pub path: String,
    pub kind: EntryKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckoutSnapshot {
    pub tree: Vec<TreeEntry>,
    pub head: String,
    pub branch: String,
    pub global_config: Vec<u8>,
}

pub struct CheckoutGuard {
    root: PathBuf,
    checkout: PathBuf,
    scratch: PathBuf,
    empty_hooks: PathBuf,
    global_config: PathBuf,
    marker: PathBuf,
    baseline: CheckoutSnapshot,
}

impl CheckoutGuard {
    /// Creates a dirty Git checkout on a non-default branch with a committed
    /// file, unstaged edit, staged file, untracked file, executable hostile
    /// hooks, hostile local Git config, and an isolated `GIT_CONFIG_GLOBAL`.
    pub fn new(label: &str) -> Self {
        let mut guard = Self::create_skeleton(label);
        guard.git(&["init", "-b", "main"]);
        guard.git(&["config", "user.name", "Test"]);
        guard.git(&["config", "user.email", "test@example.invalid"]);

        fs::write(guard.checkout.join("committed.txt"), "base content\n").unwrap();
        guard.git(&["add", "committed.txt"]);
        guard.git(&["commit", "-m", "initial commit"]);

        guard.git(&["checkout", "-b", "feature/dirty-work"]);
        fs::write(guard.checkout.join("branch.txt"), "branch content\n").unwrap();
        guard.git(&["add", "branch.txt"]);
        guard.git(&["commit", "-m", "feature commit"]);

        // Dirty working tree: unstaged edit, staged file, and untracked file.
        fs::write(
            guard.checkout.join("committed.txt"),
            "base content\nunstaged edit\n",
        )
        .unwrap();
        fs::write(guard.checkout.join("staged.txt"), "staged content\n").unwrap();
        guard.git(&["add", "staged.txt"]);
        fs::write(guard.checkout.join("untracked.txt"), "untracked content\n").unwrap();

        guard.install_hostile_hooks_and_config();
        guard.baseline = guard.snapshot();
        guard
    }

    /// Creates a clean `main`-only Git repository with an empty base commit,
    /// executable hostile hooks, hostile local Git config, and an isolated
    /// `GIT_CONFIG_GLOBAL`. Intended for tests that construct exact branch
    /// topologies before snapshotting.
    pub fn new_on_main(label: &str) -> Self {
        let mut guard = Self::create_skeleton(label);
        guard.git(&["init", "-b", "main"]);
        guard.git(&["config", "user.name", "Test"]);
        guard.git(&["config", "user.email", "test@example.invalid"]);
        guard.git(&["commit", "--allow-empty", "-m", "Base"]);
        guard.install_hostile_hooks_and_config();
        guard.baseline = guard.snapshot();
        guard
    }

    fn create_skeleton(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "sup-checkout-guard-{label}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let checkout = root.join("checkout");
        let scratch = root.join("scratch");
        let empty_hooks = root.join("empty-hooks");
        let global_config = root.join("global.gitconfig");
        let marker = root.join("PWNED");

        fs::create_dir_all(&checkout).unwrap();
        fs::create_dir_all(&scratch).unwrap();
        fs::create_dir_all(&empty_hooks).unwrap();
        fs::write(
            &global_config,
            "[user]\n\tname = Isolated Global User\n\temail = isolated@example.invalid\n[alias]\n\tst = status\n",
        )
        .unwrap();

        Self {
            root,
            checkout,
            scratch,
            empty_hooks,
            global_config,
            marker,
            baseline: CheckoutSnapshot {
                tree: Vec::new(),
                head: String::new(),
                branch: String::new(),
                global_config: Vec::new(),
            },
        }
    }

    fn install_hostile_hooks_and_config(&self) {
        let marker_posix = self.marker.to_string_lossy().replace('\\', "/");
        let hook_body = format!("#!/bin/sh\necho pwn > \"{marker_posix}\"\nexit 1\n");
        let hooks_dir = self.checkout.join(".git").join("hooks");
        fs::create_dir_all(&hooks_dir).unwrap();
        for hook in HOSTILE_HOOKS {
            let path = hooks_dir.join(hook);
            fs::write(&path, &hook_body).unwrap();
            #[cfg(unix)]
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let hostile_cmd = format!("echo pwn > \"{marker_posix}\"");
        for key in [
            "core.fsmonitor",
            "diff.external",
            "core.pager",
            "core.sshCommand",
        ] {
            self.git(&["config", key, &hostile_cmd]);
        }
    }

    pub fn checkout_dir(&self) -> &Path {
        &self.checkout
    }

    pub fn scratch_dir(&self) -> &Path {
        &self.scratch
    }

    pub fn global_config_path(&self) -> &Path {
        &self.global_config
    }

    /// Runs a git command inside `checkout_dir` with hostile hooks/config
    /// bypassed so test setup and verification never trigger them.
    pub fn git(&self, args: &[&str]) -> String {
        let mut cmd = Command::new("git");
        cmd.current_dir(&self.checkout)
            .env("GIT_CONFIG_GLOBAL", &self.global_config)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .arg("-c")
            .arg("core.fsmonitor=false")
            .arg("-c")
            .arg("maintenance.auto=false")
            .arg("-c")
            .arg("gc.auto=0")
            .arg("-c")
            .arg(format!("core.hooksPath={}", self.empty_hooks.display()))
            .arg("-c")
            .arg("diff.external=")
            .arg("-c")
            .arg("core.pager=cat")
            .args(args);
        let output = cmd.output().expect("run git");
        assert!(
            output.status.success(),
            "git {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }

    /// Builds a `sup` command executing in `checkout_dir` with all `SUP_*` and
    /// `SUPREMAL_*` environment variables unset and `GIT_CONFIG_GLOBAL`
    /// isolated to this guard's temporary config file.
    pub fn sup_command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sup"));
        for (key, _) in std::env::vars_os() {
            let key_str = key.to_string_lossy();
            if key_str.starts_with("SUP_") || key_str.starts_with("SUPREMAL_") {
                cmd.env_remove(key);
            }
        }
        cmd.current_dir(&self.checkout)
            .env("GIT_CONFIG_GLOBAL", &self.global_config)
            .env("GIT_CONFIG_NOSYSTEM", "1");
        cmd
    }

    /// Captures a full byte-level snapshot of the checkout tree, Unix file
    /// modes, `HEAD`, active branch, and `GIT_CONFIG_GLOBAL`.
    pub fn snapshot(&self) -> CheckoutSnapshot {
        let mut tree = Vec::new();
        collect_tree(&self.checkout, &self.checkout, &mut tree);
        tree.sort_by(|a, b| a.path.cmp(&b.path));

        let (head, branch) = self.read_head_and_branch();
        let global_config = fs::read(&self.global_config).unwrap();

        CheckoutSnapshot {
            tree,
            head,
            branch,
            global_config,
        }
    }

    /// Reads `HEAD` OID and active branch directly from `.git/HEAD` and loose
    /// refs when possible to avoid spawning two `git` subprocesses per
    /// snapshot, falling back to `git` for packed refs or detached `HEAD`.
    fn read_head_and_branch(&self) -> (String, String) {
        let git_dir = self.checkout.join(".git");
        if let Ok(head_contents) = fs::read_to_string(git_dir.join("HEAD")) {
            let head_trimmed = head_contents.trim();
            if let Some(ref_name) = head_trimmed.strip_prefix("ref: ") {
                let mut ref_path = git_dir;
                for component in ref_name.split('/') {
                    ref_path.push(component);
                }
                if let Ok(oid) = fs::read_to_string(&ref_path) {
                    let oid = oid.trim();
                    if oid.len() >= 40 && oid.bytes().all(|b| b.is_ascii_hexdigit()) {
                        let branch = ref_name
                            .strip_prefix("refs/heads/")
                            .unwrap_or(ref_name)
                            .to_owned();
                        return (oid.to_owned(), branch);
                    }
                }
            }
        }
        let head = self.git(&["rev-parse", "HEAD"]);
        let branch = self.git(&["symbolic-ref", "--short", "HEAD"]);
        (head, branch)
    }

    /// Verifies that the checkout, Unix modes, `HEAD`, active branch, and
    /// `GIT_CONFIG_GLOBAL` are byte-identical to `before`, and that no hostile
    /// hook or Git config command executed.
    pub fn assert_unchanged(&self, before: &CheckoutSnapshot) {
        assert!(
            !self.marker.exists(),
            "hostile Git hook or config executed (marker exists at {})",
            self.marker.display()
        );
        let after = self.snapshot();
        assert_eq!(before.head, after.head, "HEAD commit changed");
        assert_eq!(before.branch, after.branch, "active branch changed");
        assert_eq!(
            before.global_config, after.global_config,
            "GIT_CONFIG_GLOBAL was modified"
        );
        if before.tree != after.tree {
            let before_map: BTreeMap<&str, &EntryKind> = before
                .tree
                .iter()
                .map(|entry| (entry.path.as_str(), &entry.kind))
                .collect();
            let after_map: BTreeMap<&str, &EntryKind> = after
                .tree
                .iter()
                .map(|entry| (entry.path.as_str(), &entry.kind))
                .collect();

            let mut diffs = Vec::new();
            for (path, kind) in &after_map {
                match before_map.get(path) {
                    None => diffs.push(format!("added: {path}")),
                    Some(old) if old != kind => diffs.push(format!("modified: {path}")),
                    _ => {}
                }
            }
            for path in before_map.keys() {
                if !after_map.contains_key(path) {
                    diffs.push(format!("removed: {path}"));
                }
            }
            panic!(
                "checkout tree was modified ({} differences):\n{}",
                diffs.len(),
                diffs.join("\n")
            );
        }
    }

    /// Verifies that the checkout is byte-identical to the initial baseline
    /// captured when this `CheckoutGuard` was constructed.
    pub fn assert_clean(&self) {
        self.assert_unchanged(&self.baseline);
    }
}

impl Drop for CheckoutGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        make_writable_recursive(&self.root);
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn collect_tree(root: &Path, dir: &Path, out: &mut Vec<TreeEntry>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).unwrap();
        let rel = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");

        #[cfg(unix)]
        let mode = Some(meta.permissions().mode());
        #[cfg(not(unix))]
        let mode = None;

        if meta.file_type().is_symlink() {
            let target = fs::read_link(&path)
                .unwrap()
                .to_string_lossy()
                .as_bytes()
                .to_vec();
            out.push(TreeEntry {
                path: rel,
                kind: EntryKind::Symlink { target },
            });
        } else if meta.is_dir() {
            out.push(TreeEntry {
                path: rel,
                kind: EntryKind::Dir { mode },
            });
            collect_tree(root, &path, out);
        } else {
            let bytes = fs::read(&path).unwrap();
            out.push(TreeEntry {
                path: rel,
                kind: EntryKind::File { bytes, mode },
            });
        }
    }
}

#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
fn make_writable_recursive(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
        if meta.is_dir()
            && let Ok(entries) = fs::read_dir(path)
        {
            for entry in entries.flatten() {
                make_writable_recursive(&entry.path());
            }
        }
    }
}
