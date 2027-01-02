#[path = "../../../fixtures/adversarial/corpus.rs"]
#[allow(dead_code)]
mod adversarial_corpus;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_git::{GitError, ManagedMirror, RehearsalLimits, RemoteAuth, rehearse};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "supremal-git-adv-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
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

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                walk(base, &path, out);
            } else {
                let rel = path.strip_prefix(base).unwrap().to_owned();
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn adversarial_hostile_commit_messages_never_execute_or_alter_checkout() {
    let root = TempDir::new("commits");
    let source = root.path().join("source");
    let data = root.path().join("data");
    fs::create_dir_all(&source).unwrap();

    git_ok(&source, &["init", "-b", "main"]);
    git_ok(&source, &["config", "user.name", "AdversarialTest"]);
    git_ok(
        &source,
        &["config", "user.email", "adversarial@example.invalid"],
    );
    git_ok(&source, &["config", "commit.gpgsign", "false"]);
    fs::write(source.join("base.txt"), "base\n").unwrap();
    git_ok(&source, &["add", "base.txt"]);
    git_ok(&source, &["commit", "-m", "initial"]);
    let trunk = git_ok(&source, &["rev-parse", "HEAD"]);

    // Create candidate commits carrying every adversarial commit message from the shared corpus.
    let mut heads = Vec::new();
    for (idx, commit_message) in adversarial_corpus::COMMIT_MESSAGES.iter().enumerate() {
        git_ok(&source, &["checkout", "--detach", &trunk]);
        let filename = format!("candidate-{idx}.txt");
        fs::write(
            source.join(&filename),
            format!(
                "change {idx}\n{}\n",
                adversarial_corpus::PR_BODIES[idx % adversarial_corpus::PR_BODIES.len()]
            ),
        )
        .unwrap();
        git_ok(&source, &["add", "--", &filename]);
        git_ok(&source, &["commit", "-m", commit_message]);
        heads.push(git_ok(&source, &["rev-parse", "HEAD"]));
    }
    git_ok(&source, &["checkout", "main"]);

    let before = snapshot_tree(&source);
    let mirror = ManagedMirror::ensure_from_local(&data, "adversarial-repo", &source).unwrap();

    for head in &heads {
        let merge = mirror.trial_merge(&trunk, head).unwrap();
        assert!(
            merge.clean,
            "independent candidate must trial-merge cleanly"
        );
        let wt = mirror.create_worktree(head).unwrap();
        assert_eq!(git_ok(wt.path(), &["rev-parse", "HEAD"]), *head);
        drop(wt);
    }

    let rehearsal = rehearse(
        mirror.mirror_dir(),
        &trunk,
        &heads,
        RehearsalLimits::default(),
        None,
        true,
    )
    .unwrap();
    assert!(rehearsal.coverage.complete());
    assert!(rehearsal.trunk.iter().all(|row| row.result.clean));

    let after = snapshot_tree(&source);
    assert_eq!(before, after, "user checkout must stay byte-identical");
    assert!(
        fs::read_dir(mirror.worktrees_dir())
            .unwrap()
            .next()
            .is_none()
    );
    assert!(fs::read_dir(mirror.scratch_dir()).unwrap().next().is_none());
}

#[test]
fn adversarial_hostile_refs_and_option_injection_are_rejected() {
    let root = TempDir::new("refs");
    let source = root.path().join("source");
    let data = root.path().join("data");
    fs::create_dir_all(&source).unwrap();

    git_ok(&source, &["init", "-b", "main"]);
    git_ok(&source, &["config", "user.name", "AdversarialTest"]);
    git_ok(
        &source,
        &["config", "user.email", "adversarial@example.invalid"],
    );
    git_ok(&source, &["config", "commit.gpgsign", "false"]);
    fs::write(source.join("hello.txt"), "base\n").unwrap();
    git_ok(&source, &["add", "hello.txt"]);
    git_ok(&source, &["commit", "-m", "initial"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "safe-repo", &source).unwrap();

    for hostile in adversarial_corpus::HOSTILE_GIT_REFS {
        assert!(
            matches!(
                mirror.create_worktree(hostile),
                Err(GitError::InvalidArg(_))
            ),
            "create_worktree must reject hostile ref `{hostile}` with InvalidArg"
        );
        assert!(
            matches!(
                mirror.trial_merge(hostile, "HEAD"),
                Err(GitError::InvalidArg(_))
            ),
            "trial_merge(left) must reject hostile ref `{hostile}` with InvalidArg"
        );
        assert!(
            matches!(
                mirror.trial_merge("HEAD", hostile),
                Err(GitError::InvalidArg(_))
            ),
            "trial_merge(right) must reject hostile ref `{hostile}` with InvalidArg"
        );
        if hostile.starts_with('-') || hostile.contains('\n') {
            assert!(
                matches!(
                    mirror.fetch_remote_pr_heads(hostile, &[1], &RemoteAuth::Anonymous),
                    Err(GitError::InvalidArg(_))
                ),
                "fetch_remote_pr_heads must reject hostile remote `{hostile}`"
            );
        }
        if hostile.contains("..") || hostile.contains('/') || hostile.contains('\n') {
            assert!(
                matches!(
                    ManagedMirror::ensure_from_local(&data, hostile, &source),
                    Err(GitError::InvalidArg(_))
                ),
                "ensure_from_local must reject hostile repo name `{hostile}`"
            );
        }
    }
    assert!(
        fs::read_dir(mirror.worktrees_dir())
            .unwrap()
            .next()
            .is_none()
    );
    assert!(fs::read_dir(mirror.scratch_dir()).unwrap().next().is_none());
}
