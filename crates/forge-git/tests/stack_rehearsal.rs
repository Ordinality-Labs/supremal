use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_git::{RehearsalLimits, rehearse};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_repo(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "supremal-stack-rehearse-{name}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-b", "main"]);
    git(&dir, &["config", "user.name", "Test"]);
    git(&dir, &["config", "user.email", "test@example.com"]);
    dir
}

fn git(dir: &Path, args: &[&str]) -> String {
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

fn write_commit(dir: &Path, file: &str, content: &str, msg: &str) -> String {
    fs::write(dir.join(file), content).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"])
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let rel = path.strip_prefix(base).unwrap().to_path_buf();
            if path.is_dir() {
                walk(base, &path, out);
            } else {
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn rehearses_stacked_children_on_parent_chain_without_mutating_source_repo() {
    let dir = temp_repo("linear");
    write_commit(&dir, "base.txt", "line1\n", "base");
    write_commit(&dir, "other.txt", "other-0\n", "other base");

    // Create stack: parent -> child -> grandchild
    git(&dir, &["checkout", "-b", "feat-1"]);
    let parent = write_commit(&dir, "base.txt", "line1\nparent-line\n", "parent change");
    git(&dir, &["checkout", "-b", "feat-2"]);
    let child = write_commit(
        &dir,
        "base.txt",
        "line1\nparent-line\nchild-line\n",
        "child change",
    );
    git(&dir, &["checkout", "-b", "feat-3"]);
    let grandchild = write_commit(
        &dir,
        "base.txt",
        "line1\nparent-line\nchild-line\ngrandchild-line\n",
        "grandchild change",
    );

    // Advance main cleanly on an unrelated file.
    git(&dir, &["checkout", "main"]);
    let trunk = write_commit(&dir, "other.txt", "other-1\n", "advance trunk");

    // Capture full byte-for-byte snapshot of the source repo before rehearsal.
    let before = snapshot_tree(&dir);

    // Pass heads intentionally out of stack order (grandchild, child, parent).
    let report = rehearse(
        &dir,
        &trunk,
        &[grandchild.clone(), child.clone(), parent.clone()],
        RehearsalLimits::default(),
        None,
        false,
    )
    .unwrap();

    // Source checkout, refs, objects, config, and hooks must be byte-identical.
    let after = snapshot_tree(&dir);
    assert_eq!(before, after, "rehearsal must not mutate source repository");

    assert!(report.coverage.complete());
    assert_eq!(report.coverage.heads_checked, 3);
    assert_eq!(report.stack_parents.len(), 2);
    assert!(
        report
            .stack_parents
            .contains(&(child.clone(), parent.clone()))
    );
    assert!(
        report
            .stack_parents
            .contains(&(grandchild.clone(), child.clone()))
    );

    let by_head: BTreeMap<&str, &forge_git::Comparison> = report
        .trunk
        .iter()
        .map(|cmp| (cmp.right_commit.as_str(), cmp))
        .collect();
    assert_eq!(by_head[parent.as_str()].left_commit, trunk);
    assert!(by_head[parent.as_str()].result.clean);
    assert_eq!(by_head[child.as_str()].left_commit, parent);
    assert!(by_head[child.as_str()].result.clean);
    assert_eq!(by_head[grandchild.as_str()].left_commit, child);
    assert!(by_head[grandchild.as_str()].result.clean);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn child_inherits_conflict_when_parent_conflicts_with_trunk() {
    let dir = temp_repo("conflict");
    write_commit(&dir, "shared.txt", "v0\n", "base");

    git(&dir, &["checkout", "-b", "feat-1"]);
    let parent = write_commit(&dir, "shared.txt", "parent-v1\n", "parent edit");
    git(&dir, &["checkout", "-b", "feat-2"]);
    let child = write_commit(&dir, "child.txt", "child-file\n", "child edit");

    git(&dir, &["checkout", "main"]);
    let trunk = write_commit(&dir, "shared.txt", "trunk-v1\n", "trunk conflicting edit");

    let report = rehearse(
        &dir,
        &trunk,
        &[child.clone(), parent.clone()],
        RehearsalLimits::default(),
        None,
        false,
    )
    .unwrap();

    let by_head: BTreeMap<&str, &forge_git::Comparison> = report
        .trunk
        .iter()
        .map(|cmp| (cmp.right_commit.as_str(), cmp))
        .collect();
    assert!(!by_head[parent.as_str()].result.clean);
    assert_eq!(
        by_head[parent.as_str()].result.conflict_paths,
        vec!["shared.txt"]
    );
    assert!(!by_head[child.as_str()].result.clean);
    assert_eq!(
        by_head[child.as_str()].result.conflict_paths,
        vec!["shared.txt"]
    );

    let _ = fs::remove_dir_all(&dir);
}
