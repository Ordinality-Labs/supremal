use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{collections::HashMap, time::Duration};

use forge_core::derived::DerivedFileConfig;
use forge_core::diff::DiffLimits;
use forge_git::{
    CacheKey, GitError, LandingComparison, ManagedMirror, MergeKind, PrHeadFetchResult,
    RehearsalCache, RehearsalLimits, RemoteAuth, TrialMergeResult, pr_head_ref, rehearse,
    safe_git_command, safe_git_command_with_auth,
};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("supremal-git-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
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

fn init_repo(dir: &Path) -> String {
    git_ok(dir, &["init", "-b", "main"]);
    git_ok(dir, &["config", "user.name", "Test"]);
    git_ok(dir, &["config", "user.email", "test@example.invalid"]);
    fs::write(dir.join("hello.txt"), "base\n").unwrap();
    git_ok(dir, &["add", "hello.txt"]);
    git_ok(dir, &["commit", "-m", "initial"]);
    git_ok(dir, &["rev-parse", "HEAD"])
}

#[derive(Default)]
struct MemoryCache {
    entries: HashMap<(MergeKind, String, String, String), TrialMergeResult>,
    writes: Vec<MergeKind>,
}

impl RehearsalCache for MemoryCache {
    fn get(
        &self,
        key: CacheKey<'_>,
    ) -> Result<Option<TrialMergeResult>, Box<dyn std::error::Error>> {
        Ok(self
            .entries
            .get(&(
                key.kind,
                key.left_commit.into(),
                key.right_commit.into(),
                key.attributes.into(),
            ))
            .cloned())
    }

    fn put(
        &mut self,
        key: CacheKey<'_>,
        result: &TrialMergeResult,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.entries.insert(
            (
                key.kind,
                key.left_commit.into(),
                key.right_commit.into(),
                key.attributes.into(),
            ),
            result.clone(),
        );
        self.writes.push(key.kind);
        Ok(())
    }
}

fn edit_from(dir: &Path, base: &str, file: &str, contents: &str) -> String {
    git_ok(dir, &["checkout", "--detach", base]);
    fs::write(dir.join(file), contents).unwrap();
    git_ok(dir, &["add", "--", file]);
    git_ok(dir, &["commit", "-m", "edit"]);
    git_ok(dir, &["rev-parse", "HEAD"])
}

#[test]
fn rehearsal_filters_trunk_conflicts_and_reuses_immutable_pairs() {
    let dir = temp_dir("rehearsal");
    let base = init_repo(&dir);
    let trunk = edit_from(&dir, &base, "hello.txt", "trunk\n");
    let blocked = edit_from(&dir, &base, "hello.txt", "blocked\n");
    let a = edit_from(&dir, &base, "pair file.txt", "a\n");
    let b = edit_from(&dir, &base, "pair file.txt", "b\n");
    let c = edit_from(&dir, &base, "separate.txt", "c\n");
    let moved = edit_from(&dir, &trunk, "trunk-only.txt", "moved\n");
    let mut cache = MemoryCache::default();
    let mut heads = vec![blocked.clone(), a.clone(), b.clone()];
    let rehearsal = rehearse(
        &dir,
        &trunk,
        &heads,
        RehearsalLimits::default(),
        Some(&mut cache),
        true,
    )
    .unwrap();
    assert!(rehearsal.coverage.complete());
    assert_eq!(rehearsal.coverage.pairs_total, 1);
    assert_eq!(rehearsal.trunk[0].result.conflict_paths, ["hello.txt"]);
    assert!(rehearsal.trunk[1..].iter().all(|row| row.result.clean));
    assert_eq!(rehearsal.pairs[0].result.conflict_paths, ["pair file.txt"]);
    assert_eq!(
        rehearsal.landing_order.unwrap(),
        LandingComparison {
            direct_conflicts: 1,
            landing_order_conflicts: 1,
            ..Default::default()
        }
    );
    let tree_oid = rehearsal.pairs[0].result.tree_oid.as_ref().unwrap();
    assert!(
        !Command::new("git")
            .current_dir(&dir)
            .args(["cat-file", "-e", tree_oid])
            .status()
            .unwrap()
            .success()
    );

    cache.writes.clear();
    heads.reverse();
    heads.push(c);
    let rehearsal = rehearse(
        &dir,
        &trunk,
        &heads,
        RehearsalLimits::default(),
        Some(&mut cache),
        false,
    )
    .unwrap();
    assert_eq!(
        cache.writes,
        [MergeKind::Trunk, MergeKind::Pair, MergeKind::Pair]
    );
    assert_eq!(rehearsal.coverage.pairs_checked, 3);
    assert_eq!(
        rehearsal
            .pairs
            .iter()
            .filter(|row| !row.result.clean)
            .count(),
        1
    );

    cache.writes.clear();
    let rehearsal = rehearse(
        &dir,
        &moved,
        &heads,
        RehearsalLimits::default(),
        Some(&mut cache),
        false,
    )
    .unwrap();
    assert!(rehearsal.coverage.complete());
    assert_eq!(cache.writes, [MergeKind::Trunk; 4]);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rehearsal_uses_committed_merge_attributes_without_a_checkout() {
    let dir = temp_dir("rehearsal-attributes");
    let base = init_repo(&dir);
    let rules = edit_from(&dir, &base, ".gitattributes", "hello.txt merge=union\n");
    let a = edit_from(&dir, &rules, "hello.txt", "a\n");
    let b = edit_from(&dir, &rules, "hello.txt", "b\n");
    let no_rules = edit_from(&dir, &rules, ".gitattributes", "# no merge rules\n");
    let mut cache = MemoryCache::default();
    let trunk_check = rehearse(
        &dir,
        &a,
        std::slice::from_ref(&b),
        RehearsalLimits::default(),
        None,
        false,
    )
    .unwrap();
    assert!(trunk_check.trunk[0].result.clean);
    let heads = [a, b];
    let pair_check = rehearse(
        &dir,
        &rules,
        &heads,
        RehearsalLimits::default(),
        Some(&mut cache),
        true,
    )
    .unwrap();
    assert!(pair_check.pairs[0].result.clean);
    assert_eq!(pair_check.landing_order.unwrap().landing_order_conflicts, 0);
    let changed_rules = rehearse(
        &dir,
        &no_rules,
        &heads,
        RehearsalLimits::default(),
        Some(&mut cache),
        false,
    )
    .unwrap();
    assert!(!changed_rules.pairs[0].result.clean);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn landing_order_ignores_unmerged_merge_attributes() {
    let dir = temp_dir("rehearsal-landing-order-attributes");
    let trunk = init_repo(&dir);
    let rules = edit_from(&dir, &trunk, ".gitattributes", "hello.txt merge=union\n");
    let a = edit_from(&dir, &trunk, "hello.txt", "a\n");
    let b = edit_from(&dir, &trunk, "hello.txt", "b\n");
    let heads = [rules, a, b];
    let rehearsal = rehearse(&dir, &trunk, &heads, RehearsalLimits::default(), None, true).unwrap();
    assert!(rehearsal.coverage.complete());
    assert_eq!(
        rehearsal.landing_order.unwrap(),
        LandingComparison {
            direct_conflicts: 1,
            landing_order_conflicts: 1,
            ..Default::default()
        }
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rehearsal_reports_empty_limited_and_failed_runs() {
    let dir = temp_dir("rehearsal-limits");
    let trunk = init_repo(&dir);
    let head = edit_from(&dir, &trunk, "new", "new\n");
    let empty = rehearse(&dir, &trunk, &[], RehearsalLimits::default(), None, true).unwrap();
    assert!(empty.coverage.complete());
    assert_eq!(empty.landing_order, Some(LandingComparison::default()));
    let capped = rehearse(
        &dir,
        &trunk,
        &[head.clone(), trunk.clone()],
        RehearsalLimits {
            max_heads: 1,
            ..Default::default()
        },
        None,
        false,
    )
    .unwrap();
    assert!(!capped.coverage.complete());
    assert!(capped.coverage.hit_head_limit);
    assert_eq!(capped.coverage.heads_checked, 1);
    let timed = rehearse(
        &dir,
        &trunk,
        &[head],
        RehearsalLimits {
            max_duration: Duration::ZERO,
            ..Default::default()
        },
        None,
        false,
    )
    .unwrap();
    assert!(!timed.coverage.complete());
    assert!(timed.coverage.hit_time_limit);
    assert_eq!(timed.coverage.heads_checked, 0);
    assert!(
        rehearse(
            &dir,
            &trunk,
            &["f".repeat(trunk.len())],
            RehearsalLimits::default(),
            None,
            false
        )
        .is_err()
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn relative_storage_and_source_paths_work_from_git_subdirectories() {
    let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let root =
        PathBuf::from("target").join(format!("supremal-git-relative-{}-{id}", std::process::id()));
    let source = root.join("source");
    fs::create_dir_all(&source).unwrap();
    let head = init_repo(&source);

    let mirror = ManagedMirror::ensure_from_local(root.join("data"), "relative", &source).unwrap();
    assert!(mirror.data_dir().is_absolute());
    assert!(mirror.mirror_dir().is_absolute());
    let worktree = mirror.create_worktree(&head).unwrap();
    assert!(worktree.path().is_absolute());
    assert_eq!(git_ok(worktree.path(), &["rev-parse", "HEAD"]), head);
    assert!(mirror.trial_merge(&head, &head).unwrap().clean);
    drop(worktree);

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn mirrors_all_refs_and_refreshes_them_from_the_source_on_reopen() {
    let root = temp_dir("refs");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let head = init_repo(&source);
    let tracked = "refs/remotes/origin/main";
    let obsolete = "refs/remotes/origin/obsolete";
    git_ok(&source, &["update-ref", tracked, &head]);
    git_ok(&source, &["update-ref", obsolete, &head]);

    let first = ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();
    assert_eq!(first.rev_parse(tracked).unwrap(), head);
    assert_eq!(first.rev_parse(obsolete).unwrap(), head);

    git_ok(&source, &["commit", "--allow-empty", "-m", "advance"]);
    let next = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["update-ref", tracked, &next]);
    git_ok(&source, &["update-ref", "-d", obsolete]);

    let reopened = ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();
    assert_eq!(reopened.rev_parse(tracked).unwrap(), next);
    assert!(reopened.rev_parse(obsolete).is_err());
    assert!(matches!(
        ManagedMirror::ensure_from_local(&data, "repo", root.join("missing")),
        Err(GitError::CommandFailed { .. })
    ));
    assert_eq!(reopened.rev_parse(tracked).unwrap(), next);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn repairs_an_incomplete_mirror_without_discovering_its_parent_repo() {
    let root = temp_dir("incomplete");
    let head = init_repo(&root);
    let source = git_ok(&root, &["rev-parse", "--absolute-git-dir"]);
    let data = root.join("data");
    let incomplete = data.join("mirrors").join("repo.git");
    fs::create_dir_all(incomplete.join("objects")).unwrap();
    fs::write(incomplete.join("leftover"), "interrupted clone").unwrap();

    let mirror = ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();
    assert_eq!(
        git_ok(mirror.mirror_dir(), &["rev-parse", "--is-bare-repository"]),
        "true"
    );
    assert_eq!(mirror.rev_parse("HEAD").unwrap(), head);
    assert!(!incomplete.join("leftover").exists());
    assert_eq!(git_ok(&root, &["rev-parse", "HEAD"]), head);
    fs::remove_dir_all(&root).unwrap();
}

#[derive(Debug, PartialEq, Eq)]
enum SnapshotEntryKind {
    Directory,
    File(Vec<u8>),
    Symlink(PathBuf),
}

#[derive(Debug, PartialEq, Eq)]
struct SnapshotEntry {
    path: String,
    #[cfg(unix)]
    mode: u32,
    kind: SnapshotEntryKind,
}

fn snapshot_repo(dir: &Path) -> Vec<SnapshotEntry> {
    let mut entries = Vec::new();
    collect_files(dir, dir, &mut entries);
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<SnapshotEntry>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).unwrap();
        let file_type = meta.file_type();
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode()
        };
        let rel = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if file_type.is_symlink() {
            out.push(SnapshotEntry {
                path: rel,
                #[cfg(unix)]
                mode,
                kind: SnapshotEntryKind::Symlink(fs::read_link(&path).unwrap()),
            });
        } else if file_type.is_dir() {
            out.push(SnapshotEntry {
                path: rel,
                #[cfg(unix)]
                mode,
                kind: SnapshotEntryKind::Directory,
            });
            collect_files(root, &path, out);
        } else {
            out.push(SnapshotEntry {
                path: rel,
                #[cfg(unix)]
                mode,
                kind: SnapshotEntryKind::File(fs::read(&path).unwrap()),
            });
        }
    }
}

fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

fn write_executable_hook(path: &Path, marker: &Path) {
    let marker_str = marker.to_string_lossy().replace('\\', "/");
    fs::write(path, format!("#!/bin/sh\necho pwn > \"{marker_str}\"\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn dirty_source_checkout(source: &Path) {
    // Staged change
    fs::write(source.join("staged.txt"), "staged content\n").unwrap();
    git_ok(source, &["add", "staged.txt"]);
    // Unstaged edit to a tracked file
    fs::write(source.join("hello.txt"), "unstaged edit\n").unwrap();
    // Untracked file
    fs::write(source.join("untracked.txt"), "untracked content\n").unwrap();
    // Symlink in working tree
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("hello.txt", source.join("link.txt")).unwrap();
    }
}

#[test]
fn user_checkout_and_hooks_stay_byte_identical_and_hostile_hooks_never_run() {
    let root = temp_dir("hostile");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let base = init_repo(&source);

    // Build multiple branches/commits so trial_merge, rehearse, and diff exercise real history.
    git_ok(&source, &["checkout", "-b", "feature-a", &base]);
    fs::write(source.join("hello.txt"), "from-a\n").unwrap();
    fs::write(source.join("feature_a.txt"), "a\n").unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "feature a"]);
    let commit_a = git_ok(&source, &["rev-parse", "HEAD"]);

    git_ok(&source, &["checkout", "-b", "feature-b", &base]);
    fs::write(source.join("feature_b.txt"), "b\n").unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "feature b"]);
    let commit_b = git_ok(&source, &["rev-parse", "HEAD"]);

    git_ok(&source, &["checkout", "main"]);
    fs::write(source.join("trunk.txt"), "trunk\n").unwrap();
    git_ok(&source, &["add", "trunk.txt"]);
    git_ok(&source, &["commit", "-m", "advance main"]);
    let head = git_ok(&source, &["rev-parse", "HEAD"]);

    // Negative sanity check: verify an executable planted post-checkout hook actually runs
    // during an unisolated `git checkout` in a separate scratch clone.
    let sanity_clone = root.join("sanity-clone");
    let sanity_marker = root.join("SANITY_HOOK_RAN");
    git_ok(
        &root,
        &[
            // The sanity checkout below ignores system/global configuration.
            // Match its line endings even when the host enables autocrlf.
            "-c",
            "core.autocrlf=false",
            "clone",
            &source.to_string_lossy(),
            &sanity_clone.to_string_lossy(),
        ],
    );
    write_executable_hook(
        &sanity_clone.join(".git/hooks/post-checkout"),
        &sanity_marker,
    );
    let sanity_out = Command::new("git")
        .current_dir(&sanity_clone)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_device())
        .args(["checkout", "--detach", &base])
        .output()
        .unwrap();
    assert!(
        sanity_out.status.success(),
        "sanity git checkout failed: {}",
        String::from_utf8_lossy(&sanity_out.stderr)
    );
    assert!(
        sanity_marker.exists(),
        "negative sanity check failed: executable post-checkout hook did not run without isolation"
    );

    // Dirty the source checkout before planting hostile hooks/config and taking the snapshot.
    dirty_source_checkout(&source);

    let marker = root.join("PWNED");
    let marker_str = marker.to_string_lossy().replace('\\', "/");
    write_executable_hook(&source.join(".git/hooks/post-checkout"), &marker);
    write_executable_hook(&source.join(".git/hooks/reference-transaction"), &marker);
    git_ok(
        &source,
        &[
            "config",
            "core.fsmonitor",
            &format!("echo pwn > \"{marker_str}\""),
        ],
    );
    git_ok(
        &source,
        &[
            "config",
            "diff.external",
            &format!("echo pwn > \"{marker_str}\""),
        ],
    );
    git_ok(
        &source,
        &[
            "config",
            "core.alternateRefsCommand",
            &format!("sh -c 'echo pwn > \"{marker_str}\"'"),
        ],
    );

    assert!(!marker.exists(), "setup must not trigger hostile marker");
    let before = snapshot_repo(&source);

    // 1. Initial clone, rev_parse, and worktree checkout.
    let mirror = ManagedMirror::ensure_from_local(&data, "repo1", &source).unwrap();
    assert_eq!(mirror.rev_parse("HEAD").unwrap(), head);
    {
        let wt = mirror.create_worktree(&head).unwrap();
        assert!(wt.path().join("hello.txt").exists());
    }

    // 2. Plant hostile core.alternateRefsCommand on the mirror (which has alternates pointing
    //    to source/.git/objects) and exercise a reopen fetch.
    git_ok(
        mirror.mirror_dir(),
        &[
            "config",
            "core.alternateRefsCommand",
            &format!("sh -c 'echo pwn > \"{marker_str}\"'"),
        ],
    );
    let reopened = ManagedMirror::ensure_from_local(&data, "repo1", &source).unwrap();
    assert_eq!(reopened.rev_parse("HEAD").unwrap(), head);

    // 3. Trial merge on the managed mirror.
    let merge = reopened.trial_merge(&commit_a, &commit_b).unwrap();
    assert!(merge.clean);

    // 4. Rehearsal on both the hostile dirty source repo and the managed mirror.
    let source_rehearsal = rehearse(
        &source,
        &head,
        &[commit_a.clone(), commit_b.clone()],
        RehearsalLimits::default(),
        None,
        true,
    )
    .unwrap();
    assert!(source_rehearsal.coverage.complete());
    let mirror_rehearsal = rehearse(
        reopened.mirror_dir(),
        &head,
        &[commit_a.clone(), commit_b.clone()],
        RehearsalLimits::default(),
        None,
        true,
    )
    .unwrap();
    assert!(mirror_rehearsal.coverage.complete());

    // 5. Read-only revision diff directly against the hostile source repo and mirror.
    let source_diff = forge_git::diff::compare_revisions(
        &source,
        &base,
        &commit_a,
        &DerivedFileConfig::default(),
        &DiffLimits::default(),
        &[],
    )
    .unwrap();
    assert_eq!(source_diff.total_files, 2);
    let mirror_diff = forge_git::diff::compare_revisions(
        reopened.mirror_dir(),
        &base,
        &commit_a,
        &DerivedFileConfig::default(),
        &DiffLimits::default(),
        &[],
    )
    .unwrap();
    assert_eq!(mirror_diff.total_files, 2);

    let after = snapshot_repo(&source);
    assert_eq!(before, after, "user repository was modified");
    assert!(!marker.exists(), "hostile hook or config executed");
    assert!(
        fs::read_dir(reopened.worktrees_dir())
            .unwrap()
            .next()
            .is_none()
    );
    assert!(
        fs::read_dir(reopened.scratch_dir())
            .unwrap()
            .next()
            .is_none()
    );

    // 6. Also verify built-in core.fsmonitor=true cannot start a daemon or mutate the source repo.
    git_ok(&source, &["config", "core.fsmonitor", "true"]);
    let before_fsmonitor_true = snapshot_repo(&source);
    let reopened_again = ManagedMirror::ensure_from_local(&data, "repo1", &source).unwrap();
    {
        let wt = reopened_again.create_worktree(&head).unwrap();
        assert!(wt.path().join("hello.txt").exists());
    }
    assert!(
        reopened_again
            .trial_merge(&commit_a, &commit_b)
            .unwrap()
            .clean
    );
    let _ = rehearse(
        &source,
        &head,
        &[commit_a.clone(), commit_b.clone()],
        RehearsalLimits::default(),
        None,
        false,
    )
    .unwrap();
    let _ = forge_git::diff::compare_revisions(
        &source,
        &base,
        &commit_a,
        &DerivedFileConfig::default(),
        &DiffLimits::default(),
        &[],
    )
    .unwrap();
    assert_eq!(
        before_fsmonitor_true,
        snapshot_repo(&source),
        "user repository was modified when core.fsmonitor=true"
    );
    assert!(!marker.exists(), "hostile hook or config executed");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hostile_global_git_config_never_executes() {
    let root = temp_dir("hostile-global");
    let source = root.join("source");
    let hostile_home = root.join("home");
    let hostile_hooks = root.join("global-hooks");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&hostile_home).unwrap();
    fs::create_dir_all(&hostile_hooks).unwrap();

    let base = init_repo(&source);
    git_ok(&source, &["checkout", "-b", "feature-a", &base]);
    fs::write(source.join("hello.txt"), "from-a\n").unwrap();
    git_ok(&source, &["add", "hello.txt"]);
    git_ok(&source, &["commit", "-m", "feature a"]);
    let commit_a = git_ok(&source, &["rev-parse", "HEAD"]);

    git_ok(&source, &["checkout", "main"]);
    fs::write(source.join("trunk.txt"), "trunk\n").unwrap();
    git_ok(&source, &["add", "trunk.txt"]);
    git_ok(&source, &["commit", "-m", "advance main"]);
    let head = git_ok(&source, &["rev-parse", "HEAD"]);

    // Negative sanity check: hostile global config triggers during an unisolated `git diff`.
    let sanity_marker = root.join("SANITY_GLOBAL_RAN");
    let sanity_marker_str = sanity_marker.to_string_lossy().replace('\\', "/");
    let sanity_gitconfig = root.join("sanity.gitconfig");
    fs::write(
        &sanity_gitconfig,
        format!("[diff]\n\texternal = echo pwn > \"{sanity_marker_str}\"\n"),
    )
    .unwrap();
    let sanity_out = Command::new("git")
        .current_dir(&source)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", &sanity_gitconfig)
        .args(["diff", &base, &commit_a])
        .output()
        .unwrap();
    assert!(
        sanity_out.status.success(),
        "sanity git diff failed: {}",
        String::from_utf8_lossy(&sanity_out.stderr)
    );
    assert!(
        sanity_marker.exists(),
        "negative sanity check failed: hostile GIT_CONFIG_GLOBAL did not run without isolation"
    );

    dirty_source_checkout(&source);

    let marker = root.join("GLOBAL_PWNED");
    let marker_str = marker.to_string_lossy().replace('\\', "/");
    let hooks_str = hostile_hooks.to_string_lossy().replace('\\', "/");
    write_executable_hook(&hostile_hooks.join("post-checkout"), &marker);
    write_executable_hook(&hostile_hooks.join("reference-transaction"), &marker);

    let hostile_cfg = format!(
        "[core]\n\thooksPath = {hooks_str}\n\tfsmonitor = echo pwn > \"{marker_str}\"\n\talternateRefsCommand = sh -c 'echo pwn > \"{marker_str}\"'\n[diff]\n\texternal = echo pwn > \"{marker_str}\"\n"
    );
    let home_gitconfig = hostile_home.join(".gitconfig");
    let explicit_gitconfig = root.join("explicit.gitconfig");
    fs::write(&home_gitconfig, &hostile_cfg).unwrap();
    fs::write(&explicit_gitconfig, &hostile_cfg).unwrap();

    // Run forge-git operations in an isolated child process with hostile HOME and
    // GIT_CONFIG_GLOBAL so parallel tests are never affected and no unsafe set_var is needed.
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "hostile_global_config_child_process",
            "--ignored",
            "--nocapture",
        ])
        .env("HOME", &hostile_home)
        .env("USERPROFILE", &hostile_home)
        .env("GIT_CONFIG_GLOBAL", &explicit_gitconfig)
        .env("SUPREMAL_HOSTILE_GLOBAL_ROOT", &root)
        .env("SUPREMAL_HOSTILE_GLOBAL_BASE", &base)
        .env("SUPREMAL_HOSTILE_GLOBAL_COMMIT_A", &commit_a)
        .env("SUPREMAL_HOSTILE_GLOBAL_HEAD", &head)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "hostile global config child process failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr),
    );
    assert!(
        root.join("data")
            .join("mirrors")
            .join("repo-global.git")
            .exists(),
        "child process did not execute mirror operations"
    );
    assert!(
        !marker.exists(),
        "hostile HOME or GIT_CONFIG_GLOBAL executed"
    );

    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn snapshot_repo_detects_unix_mode_and_symlink_changes() {
    use std::os::unix::fs::PermissionsExt;

    let root = temp_dir("snapshot-meta");
    let file = root.join("file.txt");
    let link = root.join("link.txt");
    fs::write(&file, "same bytes\n").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink("file.txt", &link).unwrap();

    let baseline = snapshot_repo(&root);

    // Changing only Unix permissions must change the snapshot.
    fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
    let after_chmod = snapshot_repo(&root);
    assert_ne!(baseline, after_chmod);

    // Changing a symlink target (even to a dangling target) must change the snapshot without panicking.
    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("dangling-target.txt", &link).unwrap();
    let after_relink = snapshot_repo(&root);
    assert_ne!(after_chmod, after_relink);

    let _ = fs::remove_dir_all(&root);
}

#[test]
#[ignore = "invoked in a subprocess by hostile_global_git_config_never_executes"]
fn hostile_global_config_child_process() {
    let Ok(root) = std::env::var("SUPREMAL_HOSTILE_GLOBAL_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let source = root.join("source");
    let data = root.join("data");
    let marker = root.join("GLOBAL_PWNED");
    let base = std::env::var("SUPREMAL_HOSTILE_GLOBAL_BASE").unwrap();
    let commit_a = std::env::var("SUPREMAL_HOSTILE_GLOBAL_COMMIT_A").unwrap();
    let head = std::env::var("SUPREMAL_HOSTILE_GLOBAL_HEAD").unwrap();

    let before = snapshot_repo(&source);

    let mirror = ManagedMirror::ensure_from_local(&data, "repo-global", &source).unwrap();
    assert_eq!(mirror.rev_parse("HEAD").unwrap(), head);
    {
        let wt = mirror.create_worktree(&head).unwrap();
        assert!(wt.path().join("hello.txt").exists());
    }
    let reopened = ManagedMirror::ensure_from_local(&data, "repo-global", &source).unwrap();
    assert!(reopened.trial_merge(&head, &commit_a).unwrap().clean);
    let rehearsal = rehearse(
        &source,
        &head,
        std::slice::from_ref(&commit_a),
        RehearsalLimits::default(),
        None,
        true,
    )
    .unwrap();
    assert!(rehearsal.coverage.complete());
    let diff = forge_git::diff::compare_revisions(
        &source,
        &base,
        &commit_a,
        &DerivedFileConfig::default(),
        &DiffLimits::default(),
        &[],
    )
    .unwrap();
    assert_eq!(diff.total_files, 1);

    assert_eq!(
        before,
        snapshot_repo(&source),
        "user repository was modified under hostile global Git config"
    );
    assert!(!marker.exists(), "hostile global Git config executed");
}

#[test]
fn trial_merge_detects_clean_conflict_and_case_only_names_and_cleans_scratch() {
    let root = temp_dir("merge");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let base = init_repo(&source);

    // Branch a: edits hello.txt and adds Foo.txt
    git_ok(&source, &["checkout", "-b", "branch-a"]);
    fs::write(source.join("hello.txt"), "from-a\n").unwrap();
    fs::write(source.join("Foo.txt"), "upper\n").unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "a"]);
    let commit_a = git_ok(&source, &["rev-parse", "HEAD"]);

    // Branch b: edits hello.txt (conflict)
    git_ok(&source, &["checkout", "-b", "branch-b", &base]);
    fs::write(source.join("hello.txt"), "from-b\n").unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "b"]);
    let commit_b = git_ok(&source, &["rev-parse", "HEAD"]);

    // Branch c: adds foo.txt (differs only by case from Foo.txt)
    git_ok(&source, &["checkout", "-b", "branch-c", &base]);
    fs::write(source.join("foo.txt"), "lower\n").unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "c"]);
    let commit_c = git_ok(&source, &["rev-parse", "HEAD"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "repo2", &source).unwrap();

    let conflict = mirror.trial_merge(&commit_a, &commit_b).unwrap();
    assert!(!conflict.clean);
    assert!(conflict.conflict_paths.contains(&"hello.txt".to_owned()));

    // Clean merge with case-only filename difference works on Windows via merge-tree.
    let case_merge = mirror.trial_merge(&commit_a, &commit_c).unwrap();
    assert!(case_merge.clean);
    assert!(case_merge.tree_oid.is_some());

    // Scratch directory must be empty after trial merges.
    assert!(fs::read_dir(mirror.scratch_dir()).unwrap().next().is_none());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cleans_up_stale_worktrees_and_scratch_after_crash() {
    let root = temp_dir("crash");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    init_repo(&source);

    let mirror = ManagedMirror::ensure_from_local(&data, "repo3", &source).unwrap();
    let stale_wt = mirror.worktrees_dir().join("wt-crashed-999");
    let stale_sc = mirror.scratch_dir().join("merge-crashed-999");
    fs::create_dir_all(&stale_wt).unwrap();
    fs::create_dir_all(&stale_sc).unwrap();
    fs::write(stale_wt.join("leftover.txt"), "x").unwrap();
    fs::write(stale_sc.join("leftover.obj"), "y").unwrap();

    let reopened = ManagedMirror::ensure_from_local(&data, "repo3", &source).unwrap();
    assert!(!stale_wt.exists());
    assert!(!stale_sc.exists());
    assert!(
        fs::read_dir(reopened.worktrees_dir())
            .unwrap()
            .next()
            .is_none()
    );
    assert!(
        fs::read_dir(reopened.scratch_dir())
            .unwrap()
            .next()
            .is_none()
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn reopening_preserves_live_worktrees_until_their_guards_drop() {
    let root = temp_dir("live");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let head = init_repo(&source);

    let mirror = ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();
    let first = mirror.create_worktree(&head).unwrap();
    let reopened = ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();
    let second = reopened.create_worktree(&head).unwrap();
    drop(first);

    let stale = mirror.worktrees_dir().join("wt-crashed-999");
    fs::create_dir_all(&stale).unwrap();
    reopened.cleanup_stale().unwrap();
    assert_eq!(git_ok(second.path(), &["rev-parse", "HEAD"]), head);
    assert!(stale.exists());

    drop(second);
    reopened.cleanup_stale().unwrap();
    assert!(
        fs::read_dir(mirror.worktrees_dir())
            .unwrap()
            .next()
            .is_none()
    );
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn rejects_option_injection_arguments() {
    let root = temp_dir("inject");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    init_repo(&source);

    assert!(matches!(
        ManagedMirror::ensure_from_local(&data, "../escape", &source),
        Err(GitError::InvalidArg(_))
    ));
    let mirror = ManagedMirror::ensure_from_local(&data, "safe", &source).unwrap();
    assert!(matches!(
        mirror.create_worktree("--upload-pack=evil"),
        Err(GitError::InvalidArg(_))
    ));
    assert!(matches!(
        mirror.trial_merge("--help", "HEAD"),
        Err(GitError::InvalidArg(_))
    ));
    assert!(matches!(
        mirror.fetch_remote_pr_heads("--upload-pack=evil", &[1], &RemoteAuth::Anonymous),
        Err(GitError::InvalidArg(_))
    ));
    assert!(matches!(
        mirror.fetch_remote_pr_heads("", &[1], &RemoteAuth::Anonymous),
        Err(GitError::InvalidArg(_))
    ));
    assert!(matches!(
        mirror.fetch_remote_pr_heads(
            "https://example.invalid/repo.git\n--bad",
            &[1],
            &RemoteAuth::Anonymous
        ),
        Err(GitError::InvalidArg(_))
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn open_existing_reads_mirror_without_locking_or_writing_directories() {
    let root = temp_dir("open-existing");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let head = init_repo(&source);

    let synced = ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();
    let recorded_ts = synced
        .last_refreshed_at_ms()
        .expect("sync records timestamp");
    assert!(recorded_ts > 0);

    // Remove lock file and auxiliary directories to verify open_existing does not recreate them.
    let setup_lock = synced.mirror_dir().with_extension("setup.lock");
    let _ = fs::remove_file(&setup_lock);
    fs::remove_dir_all(synced.worktrees_dir()).unwrap();
    fs::remove_dir_all(synced.scratch_dir()).unwrap();

    let opened = ManagedMirror::open_existing(&data, "repo").unwrap();
    assert_eq!(opened.mirror_dir(), synced.mirror_dir());
    assert_eq!(opened.rev_parse("HEAD").unwrap(), head);
    assert_eq!(opened.last_refreshed_at_ms(), Some(recorded_ts));
    assert!(
        !setup_lock.exists(),
        "open_existing must not create setup.lock"
    );
    assert!(
        !opened.worktrees_dir().exists(),
        "open_existing must not create worktrees dir"
    );
    assert!(
        !opened.scratch_dir().exists(),
        "open_existing must not create scratch dir"
    );

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn open_existing_rejects_missing_non_bare_and_invalid_repo_ids() {
    let root = temp_dir("open-existing-errors");
    let data = root.join("data");

    // Missing data_dir / mirror_dir returns MirrorNotFound without creating directories.
    let missing_err = ManagedMirror::open_existing(&data, "missing")
        .err()
        .unwrap();
    let expected_path = std::path::absolute(&data)
        .unwrap()
        .join("mirrors")
        .join("missing.git");
    assert!(matches!(missing_err, GitError::MirrorNotFound(ref p) if p == &expected_path));
    assert!(missing_err.to_string().contains("missing.git"));
    assert!(
        !data.exists(),
        "open_existing must not create missing data_dir"
    );

    // Incomplete / non-bare directory returns MirrorNotFound.
    let incomplete = data.join("mirrors").join("broken.git");
    fs::create_dir_all(&incomplete).unwrap();
    fs::write(incomplete.join("not-a-repo"), "x").unwrap();
    assert!(matches!(
        ManagedMirror::open_existing(&data, "broken"),
        Err(GitError::MirrorNotFound(p)) if p == std::path::absolute(&incomplete).unwrap()
    ));

    // Invalid repo_id values return InvalidArg.
    for invalid in ["", "-flag", "../escape", "a/b", "a\\b"] {
        assert!(
            matches!(
                ManagedMirror::open_existing(&data, invalid),
                Err(GitError::InvalidArg(_))
            ),
            "expected InvalidArg for {invalid:?}"
        );
    }

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn open_existing_handles_legacy_mirror_without_refresh_timestamp() {
    let root = temp_dir("legacy-mirror");
    let data = root.join("data");
    let mirror_dir = data.join("mirrors").join("legacy.git");
    fs::create_dir_all(&mirror_dir).unwrap();
    git_ok(&mirror_dir, &["init", "--bare"]);

    let opened = ManagedMirror::open_existing(&data, "legacy").unwrap();
    assert_eq!(opened.last_refreshed_at_ms(), None);
    assert_eq!(opened.refresh_age(), None);
    assert_eq!(opened.refresh_age_at(10_000), None);

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn refresh_timestamp_updates_on_sync_survives_failed_fetch_and_saturates_age() {
    let root = temp_dir("refresh-ts");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    init_repo(&source);

    let first = ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();
    let initial_ts = first
        .last_refreshed_at_ms()
        .expect("initial clone writes refresh timestamp");
    assert!(initial_ts > 0);
    assert!(first.refresh_age().is_some());

    // Backdate the persisted timestamp to prove a subsequent sync rewrites it.
    let ts_file = first.mirror_dir().join("supremal-last-refreshed-at-ms");
    fs::write(&ts_file, "1000\n").unwrap();
    assert_eq!(first.last_refreshed_at_ms(), Some(1000));
    assert_eq!(
        first.refresh_age_at(3_500),
        Some(Duration::from_millis(2_500))
    );
    assert_eq!(first.refresh_age_at(1_000), Some(Duration::ZERO));
    assert_eq!(first.refresh_age_at(500), Some(Duration::ZERO));

    // Successful fetch updates the persisted timestamp.
    git_ok(&source, &["commit", "--allow-empty", "-m", "advance"]);
    let synced = ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();
    let updated_ts = synced
        .last_refreshed_at_ms()
        .expect("successful fetch updates refresh timestamp");
    assert!(updated_ts >= initial_ts);
    assert!(updated_ts > 1000);

    // Failed fetch leaves the previous timestamp intact.
    assert!(matches!(
        ManagedMirror::ensure_from_local(&data, "repo", root.join("missing-source")),
        Err(GitError::CommandFailed { .. })
    ));
    let reopened = ManagedMirror::open_existing(&data, "repo").unwrap();
    assert_eq!(reopened.last_refreshed_at_ms(), Some(updated_ts));
    assert_eq!(
        reopened.refresh_age_at(updated_ts.saturating_add(4_200)),
        Some(Duration::from_millis(4_200))
    );
    assert_eq!(
        reopened.refresh_age_at(updated_ts.saturating_sub(1_000)),
        Some(Duration::ZERO)
    );

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn fetches_remote_pr_heads_runs_trial_merge_and_preserves_refs_on_local_refresh() {
    let root = temp_dir("pr-heads");
    let source = root.join("source");
    let remote = root.join("remote.git");
    let fork = root.join("fork");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let base = init_repo(&source);

    // Create a bare remote fixture initialized from the local checkout.
    git_ok(
        &root,
        &[
            "clone",
            "--bare",
            &source.to_string_lossy(),
            &remote.to_string_lossy(),
        ],
    );

    // Create two unfetched fork PR heads and publish them only as refs/pull/<n>/head on the remote.
    git_ok(
        &root,
        &["clone", &remote.to_string_lossy(), &fork.to_string_lossy()],
    );
    git_ok(&fork, &["config", "user.name", "Fork Author"]);
    git_ok(&fork, &["config", "user.email", "fork@example.invalid"]);

    // PR 12: edits hello.txt (will conflict with PR 13).
    git_ok(&fork, &["checkout", "-b", "pr-12", &base]);
    fs::write(fork.join("hello.txt"), "from-pr-12\n").unwrap();
    git_ok(&fork, &["add", "hello.txt"]);
    git_ok(&fork, &["commit", "-m", "pr 12"]);
    let pr12_oid = git_ok(&fork, &["rev-parse", "HEAD"]);
    git_ok(&fork, &["push", "origin", "HEAD:refs/pull/12/head"]);

    // PR 13: also edits hello.txt (conflicts with PR 12).
    git_ok(&fork, &["checkout", "-b", "pr-13", &base]);
    fs::write(fork.join("hello.txt"), "from-pr-13\n").unwrap();
    git_ok(&fork, &["add", "hello.txt"]);
    git_ok(&fork, &["commit", "-m", "pr 13"]);
    let pr13_oid = git_ok(&fork, &["rev-parse", "HEAD"]);
    git_ok(&fork, &["push", "origin", "HEAD:refs/pull/13/head"]);

    // PR 14: adds an independent file (clean merge with PR 12).
    git_ok(&fork, &["checkout", "-b", "pr-14", &base]);
    fs::write(fork.join("extra.txt"), "from-pr-14\n").unwrap();
    git_ok(&fork, &["add", "extra.txt"]);
    git_ok(&fork, &["commit", "-m", "pr 14"]);
    let pr14_oid = git_ok(&fork, &["rev-parse", "HEAD"]);
    git_ok(&fork, &["push", "origin", "HEAD:refs/pull/14/head"]);

    // Track an obsolete ref in local source to verify local refresh still prunes stale refs.
    let obsolete = "refs/remotes/origin/obsolete";
    git_ok(&source, &["update-ref", obsolete, &base]);

    let source_before = snapshot_repo(&source);
    let mirror = ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();

    // Empty PR list returns empty result immediately.
    let remote_str = remote.to_string_lossy().into_owned();
    let empty = mirror
        .fetch_remote_pr_heads(&remote_str, &[], &RemoteAuth::Anonymous)
        .unwrap();
    assert_eq!(empty, PrHeadFetchResult::default());

    // Fetch PR heads (with a duplicate number to verify deduplication).
    let fetched = mirror
        .fetch_remote_pr_heads(&remote_str, &[12, 13, 14, 12], &RemoteAuth::Anonymous)
        .unwrap();
    assert_eq!(
        fetched,
        PrHeadFetchResult {
            fetched: BTreeMap::from([
                (12, pr12_oid.clone()),
                (13, pr13_oid.clone()),
                (14, pr14_oid.clone()),
            ]),
            missing: Vec::new(),
        }
    );

    // Fetched heads live under refs/supremal/pull/<n>/head and work with trial_merge.
    assert_eq!(mirror.rev_parse(&pr_head_ref(12)).unwrap(), pr12_oid);
    assert_eq!(mirror.rev_parse(&pr_head_ref(13)).unwrap(), pr13_oid);
    assert_eq!(mirror.rev_parse(&pr_head_ref(14)).unwrap(), pr14_oid);

    let conflict = mirror.trial_merge(&pr12_oid, &pr13_oid).unwrap();
    assert!(!conflict.clean);
    assert!(conflict.conflict_paths.contains(&"hello.txt".to_owned()));

    let clean = mirror.trial_merge(&pr12_oid, &pr14_oid).unwrap();
    assert!(clean.clean);
    assert!(clean.tree_oid.is_some());

    // User checkout must remain byte-identical after mirror creation and remote fetch (R7.5).
    assert_eq!(source_before, snapshot_repo(&source));

    // Advance local source and delete obsolete ref, then refresh via ensure_from_local.
    git_ok(&source, &["commit", "--allow-empty", "-m", "advance main"]);
    let new_main = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["update-ref", "-d", obsolete]);

    let reopened = ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();
    assert_eq!(reopened.rev_parse("refs/heads/main").unwrap(), new_main);
    assert!(
        reopened.rev_parse(obsolete).is_err(),
        "stale local/origin refs must still be pruned"
    );
    assert_eq!(
        reopened.rev_parse(&pr_head_ref(12)).unwrap(),
        pr12_oid,
        "fetched PR refs must be preserved across local refreshes"
    );
    assert_eq!(reopened.rev_parse(&pr_head_ref(13)).unwrap(), pr13_oid);
    assert_eq!(reopened.rev_parse(&pr_head_ref(14)).unwrap(), pr14_oid);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fetch_remote_pr_heads_reports_missing_refs_and_propagates_remote_errors() {
    let root = temp_dir("pr-missing");
    let source = root.join("source");
    let remote = root.join("remote.git");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let base = init_repo(&source);

    git_ok(
        &root,
        &[
            "clone",
            "--bare",
            &source.to_string_lossy(),
            &remote.to_string_lossy(),
        ],
    );
    git_ok(&remote, &["update-ref", "refs/pull/7/head", &base]);

    let mirror = ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();
    let remote_str = remote.to_string_lossy().into_owned();

    // Mixed batch: PR 7 exists, PR 99 does not.
    let partial = mirror
        .fetch_remote_pr_heads(&remote_str, &[7, 99], &RemoteAuth::Anonymous)
        .unwrap();
    assert_eq!(
        partial,
        PrHeadFetchResult {
            fetched: BTreeMap::from([(7, base.clone())]),
            missing: vec![99],
        }
    );
    assert_eq!(mirror.rev_parse(&pr_head_ref(7)).unwrap(), base);
    assert!(mirror.rev_parse(&pr_head_ref(99)).is_err());

    // Single missing PR deletes any previously fetched stale ref and reports missing.
    git_ok(&remote, &["update-ref", "-d", "refs/pull/7/head"]);
    let gone = mirror
        .fetch_remote_pr_heads(&remote_str, &[7], &RemoteAuth::Anonymous)
        .unwrap();
    assert_eq!(
        gone,
        PrHeadFetchResult {
            fetched: BTreeMap::new(),
            missing: vec![7],
        }
    );
    assert!(mirror.rev_parse(&pr_head_ref(7)).is_err());

    // Non-missing-ref errors (e.g. nonexistent remote) propagate directly.
    let missing_remote = root.join("does-not-exist.git");
    assert!(matches!(
        mirror.fetch_remote_pr_heads(
            &missing_remote.to_string_lossy(),
            &[7],
            &RemoteAuth::Anonymous,
        ),
        Err(GitError::CommandFailed { .. })
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn safe_git_command_scopes_gh_credentials_while_keeping_hardening_flags() {
    let args_of = |cmd: &Command| -> Vec<String> {
        cmd.get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    };
    let env_map = |cmd: &Command| -> BTreeMap<String, Option<String>> {
        cmd.get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect()
    };

    // Local / anonymous mode keeps credential.helper empty and strips credential env vars.
    let anon = safe_git_command(None, &["status"], None, false);
    let anon_args = args_of(&anon);
    assert!(anon_args.contains(&"credential.helper=".to_owned()));
    assert!(!anon_args.contains(&"credential.helper=!gh auth git-credential".to_owned()));
    assert!(anon_args.contains(&"core.fsmonitor=false".to_owned()));
    assert!(anon_args.contains(&"core.alternateRefsCommand=".to_owned()));
    assert!(anon_args.contains(&"submodule.recurse=false".to_owned()));
    let anon_envs = env_map(&anon);
    assert_eq!(
        anon_envs.get("GIT_CONFIG_NOSYSTEM"),
        Some(&Some("1".to_owned()))
    );
    assert_eq!(
        anon_envs.get("GIT_TERMINAL_PROMPT"),
        Some(&Some("0".to_owned()))
    );
    assert_eq!(anon_envs.get("GH_TOKEN"), Some(&None));
    assert_eq!(anon_envs.get("GITHUB_TOKEN"), Some(&None));
    assert_eq!(anon_envs.get("GH_CONFIG_DIR"), Some(&None));
    assert_eq!(anon_envs.get("GIT_ASKPASS"), Some(&None));
    assert_eq!(anon_envs.get("SSH_ASKPASS"), Some(&None));

    // InheritEnv mode preserves allow_credentials=true behavior without enabling gh helper.
    let inherit = safe_git_command(None, &["fetch"], None, true);
    let inherit_args = args_of(&inherit);
    assert!(inherit_args.contains(&"credential.helper=".to_owned()));
    assert!(!inherit_args.contains(&"credential.helper=!gh auth git-credential".to_owned()));
    let inherit_envs = env_map(&inherit);
    assert!(!inherit_envs.contains_key("GH_TOKEN"));
    assert!(!inherit_envs.contains_key("GITHUB_TOKEN"));

    // GhCli without explicit config_dir enables the gh credential helper and keeps hardening.
    let gh_default = safe_git_command_with_auth(
        None,
        &["fetch"],
        None,
        &RemoteAuth::GhCli { config_dir: None },
    );
    let gh_default_args = args_of(&gh_default);
    let reset_pos = gh_default_args
        .iter()
        .position(|a| a == "credential.helper=")
        .expect("credential.helper reset must precede gh helper");
    let gh_pos = gh_default_args
        .iter()
        .position(|a| a == "credential.helper=!gh auth git-credential")
        .expect("gh credential helper must be configured");
    assert!(reset_pos < gh_pos);
    assert!(gh_default_args.contains(&"filter.lfs.clean=".to_owned()));
    assert!(gh_default_args.contains(&"submodule.recurse=false".to_owned()));
    let gh_default_envs = env_map(&gh_default);
    assert_eq!(
        gh_default_envs.get("GIT_CONFIG_NOSYSTEM"),
        Some(&Some("1".to_owned()))
    );
    assert!(gh_default_envs.contains_key("GIT_CONFIG_GLOBAL"));
    assert!(!gh_default_envs.contains_key("GH_CONFIG_DIR"));
    assert_eq!(gh_default_envs.get("GIT_ASKPASS"), Some(&None));
    assert_eq!(gh_default_envs.get("SSH_ASKPASS"), Some(&None));

    // GhCli with explicit config_dir sets GH_CONFIG_DIR and clears ambient token overrides.
    let acct_dir = PathBuf::from("/tmp/supremal-account-gh-config");
    let gh_scoped = safe_git_command_with_auth(
        None,
        &["fetch"],
        None,
        &RemoteAuth::GhCli {
            config_dir: Some(acct_dir.clone()),
        },
    );
    let gh_scoped_envs = env_map(&gh_scoped);
    assert_eq!(
        gh_scoped_envs
            .get("GH_CONFIG_DIR")
            .and_then(|v| v.as_deref()),
        Some(OsStr::new(&acct_dir).to_string_lossy().as_ref())
    );
    assert_eq!(gh_scoped_envs.get("GH_TOKEN"), Some(&None));
    assert_eq!(gh_scoped_envs.get("GITHUB_TOKEN"), Some(&None));
    assert_eq!(gh_scoped_envs.get("GIT_ASKPASS"), Some(&None));
    assert_eq!(gh_scoped_envs.get("SSH_ASKPASS"), Some(&None));
}

#[cfg(unix)]
#[test]
fn fetch_remote_pr_heads_batches_200_prs_with_constant_subprocesses_and_single_race_retry() {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt;

    let root = temp_dir("pr-batch-200");
    let source = root.join("source");
    let remote = root.join("remote.git");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let base = init_repo(&source);

    git_ok(
        &root,
        &[
            "clone",
            "--bare",
            &source.to_string_lossy(),
            &remote.to_string_lossy(),
        ],
    );

    // Seed 200 PR head refs on the bare remote in one update-ref call.
    let mut seed = String::new();
    for pr in 1u64..=200 {
        seed.push_str(&format!("create refs/pull/{pr}/head {base}\n"));
    }
    let mut child = Command::new("git")
        .current_dir(&remote)
        .args(["update-ref", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(seed.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());

    // Locate the real git binary so our PATH wrapper can delegate to it.
    let real_git = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v git"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let wrapper_dir = root.join("bin");
    fs::create_dir_all(&wrapper_dir).unwrap();
    let log_file = root.join("git-calls.log");
    let race_flag = root.join("trigger-race");
    let wrapper = wrapper_dir.join("git");
    let script = format!(
        "#!/bin/sh\n\
         printf '%s\\n' \"$*\" >> \"{log}\"\n\
         \"{real_git}\" \"$@\"\n\
         status=$?\n\
         if [ \"$status\" -eq 0 ] && [ -f \"{race_flag}\" ]; then\n\
           case \" $* \" in\n\
             *\" ls-remote \"*)\n\
               rm -f \"{race_flag}\"\n\
               \"{real_git}\" -C \"{remote}\" update-ref -d refs/pull/42/head\n\
               ;;\n\
           esac\n\
         fi\n\
         exit \"$status\"\n",
        log = log_file.to_string_lossy(),
        real_git = real_git,
        race_flag = race_flag.to_string_lossy(),
        remote = remote.to_string_lossy(),
    );
    fs::write(&wrapper, script).unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    // Create the mirror before enabling the wrapper so we only count PR fetch calls.
    ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();

    let old_path = std::env::var_os("PATH").unwrap_or_default();
    let new_path = format!(
        "{}:{}",
        wrapper_dir.to_string_lossy(),
        old_path.to_string_lossy()
    );
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "fetch_200_pr_heads_child_process",
            "--ignored",
            "--nocapture",
        ])
        .env("PATH", new_path)
        .env("SUPREMAL_PR_BATCH_ROOT", &root)
        .env("SUPREMAL_PR_BATCH_BASE", &base)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "child process failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
#[ignore = "invoked in a subprocess by fetch_remote_pr_heads_batches_200_prs_with_constant_subprocesses_and_single_race_retry"]
fn fetch_200_pr_heads_child_process() {
    let Ok(root) = std::env::var("SUPREMAL_PR_BATCH_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let data = root.join("data");
    let remote = root.join("remote.git");
    let log_file = root.join("git-calls.log");
    let race_flag = root.join("trigger-race");
    let base = std::env::var("SUPREMAL_PR_BATCH_BASE").unwrap();
    let remote_str = remote.to_string_lossy().into_owned();
    let prs: Vec<u64> = (1..=200).collect();

    let mirror = ManagedMirror::open_existing(&data, "repo").unwrap();

    // 1. Happy path: 200 PRs, 0 missing -> O(1) Git subprocesses (ls-remote, fetch, for-each-ref).
    let _ = fs::remove_file(&log_file);
    let happy = mirror
        .fetch_remote_pr_heads(&remote_str, &prs, &RemoteAuth::Anonymous)
        .unwrap();
    assert_eq!(happy.fetched.len(), 200);
    assert!(happy.missing.is_empty());
    assert_eq!(happy.fetched.get(&1), Some(&base));
    let happy_calls = fs::read_to_string(&log_file).unwrap().lines().count();
    assert_eq!(
        happy_calls, 3,
        "expected 3 Git subprocesses for 200 present PRs, got {happy_calls}"
    );

    // 2. One missing PR with a stale local ref -> 4 Git subprocesses (ls-remote, fetch, for-each-ref, update-ref).
    git_ok(&remote, &["update-ref", "-d", "refs/pull/137/head"]);
    let _ = fs::remove_file(&log_file);
    let one_missing = mirror
        .fetch_remote_pr_heads(&remote_str, &prs, &RemoteAuth::Anonymous)
        .unwrap();
    let missing_calls = fs::read_to_string(&log_file).unwrap().lines().count();
    assert_eq!(
        missing_calls, 4,
        "expected 4 Git subprocesses for 199 present + 1 stale missing PR, got {missing_calls}"
    );
    assert_eq!(one_missing.fetched.len(), 199);
    assert_eq!(one_missing.missing, vec![137]);
    assert!(mirror.rev_parse(&pr_head_ref(137)).is_err());

    // 3. Race: PR 42 disappears between ls-remote and fetch -> single re-preflight retry (6 subprocesses).
    fs::write(&race_flag, "1").unwrap();
    let _ = fs::remove_file(&log_file);
    let raced = mirror
        .fetch_remote_pr_heads(&remote_str, &prs, &RemoteAuth::Anonymous)
        .unwrap();
    let race_calls = fs::read_to_string(&log_file).unwrap().lines().count();
    assert_eq!(
        race_calls, 6,
        "expected 6 Git subprocesses on single race retry, got {race_calls}"
    );
    assert_eq!(raced.fetched.len(), 198);
    assert_eq!(raced.missing, vec![42, 137]);
    assert!(mirror.rev_parse(&pr_head_ref(42)).is_err());
}

#[cfg(unix)]
#[test]
fn ensure_from_local_does_not_block_on_slow_remote_pr_head_fetch() {
    use std::os::unix::fs::PermissionsExt;

    let root = temp_dir("pr-lock-narrow");
    let source = root.join("source");
    let remote = root.join("remote.git");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let base = init_repo(&source);

    git_ok(
        &root,
        &[
            "clone",
            "--bare",
            &source.to_string_lossy(),
            &remote.to_string_lossy(),
        ],
    );
    git_ok(&remote, &["update-ref", "refs/pull/7/head", &base]);
    ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();

    // Advance source so ensure_from_local has real fetch work to perform while PR fetch is blocked.
    git_ok(&source, &["commit", "--allow-empty", "-m", "local advance"]);
    let advanced = git_ok(&source, &["rev-parse", "HEAD"]);

    let started = root.join("ssh-started");
    let release = root.join("ssh-release");
    let ssh_script = root.join("slow-ssh.sh");
    fs::write(
        &ssh_script,
        format!(
            "#!/bin/sh\n\
             : > \"{started}\"\n\
             while [ ! -f \"{release}\" ]; do\n\
               sleep 0.01\n\
             done\n\
             exec git-upload-pack \"{remote}\"\n",
            started = started.to_string_lossy(),
            release = release.to_string_lossy(),
            remote = remote.to_string_lossy(),
        ),
    )
    .unwrap();
    fs::set_permissions(&ssh_script, fs::Permissions::from_mode(0o755)).unwrap();

    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "ensure_from_local_concurrent_pr_fetch_child_process",
            "--ignored",
            "--nocapture",
        ])
        .env("GIT_SSH_COMMAND", &ssh_script)
        .env("GIT_SSH_VARIANT", "simple")
        .env("SUPREMAL_LOCK_TEST_ROOT", &root)
        .env("SUPREMAL_LOCK_TEST_BASE", &base)
        .env("SUPREMAL_LOCK_TEST_ADVANCED", &advanced)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "concurrent lock test child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
#[ignore = "invoked in a subprocess by ensure_from_local_does_not_block_on_slow_remote_pr_head_fetch"]
fn ensure_from_local_concurrent_pr_fetch_child_process() {
    let Ok(root) = std::env::var("SUPREMAL_LOCK_TEST_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let data = root.join("data");
    let source = root.join("source");
    let started = root.join("ssh-started");
    let release = root.join("ssh-release");
    let base = std::env::var("SUPREMAL_LOCK_TEST_BASE").unwrap();
    let advanced = std::env::var("SUPREMAL_LOCK_TEST_ADVANCED").unwrap();

    let mirror = ManagedMirror::open_existing(&data, "repo").unwrap();
    let pr_thread = std::thread::spawn(move || {
        mirror.fetch_remote_pr_heads("ssh://fake-host/repo", &[7], &RemoteAuth::InheritEnv)
    });

    // Wait until fetch_remote_pr_heads is actively inside its remote network call.
    for _ in 0..400 {
        if started.exists() {
            break;
        }
        std::thread::park_timeout(Duration::from_millis(5));
    }
    assert!(
        started.exists(),
        "remote PR fetch did not reach SSH transport"
    );

    // Must complete without waiting on the blocked remote PR fetch.
    let refreshed = ManagedMirror::ensure_from_local(&data, "repo", &source).unwrap();
    assert_eq!(refreshed.rev_parse("refs/heads/main").unwrap(), advanced);

    // Release the slow remote PR fetch and confirm it completes cleanly.
    fs::write(&release, "go").unwrap();
    let fetched = pr_thread.join().unwrap().unwrap();
    assert_eq!(fetched.fetched.get(&7), Some(&base));
    assert!(fetched.missing.is_empty());
}
