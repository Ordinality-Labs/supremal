use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{collections::HashMap, time::Duration};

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
fn rehearsal_parallel_sharding_is_deterministic_and_leaves_source_untouched() {
    let dir = temp_dir("rehearsal-parallel-deterministic");
    let trunk = init_repo(&dir);
    let mut heads = Vec::new();
    for i in 0..16 {
        let head = if i % 4 == 0 {
            edit_from(&dir, &trunk, "contested.txt", &format!("branch-{i}\n"))
        } else {
            edit_from(
                &dir,
                &trunk,
                &format!("file-{i}.txt"),
                &format!("val-{i}\n"),
            )
        };
        heads.push(head);
    }

    let mut cache = MemoryCache::default();
    let cold = rehearse(
        &dir,
        &trunk,
        &heads,
        RehearsalLimits::default(),
        Some(&mut cache),
        true,
    )
    .unwrap();
    assert!(cold.coverage.complete());
    assert_eq!(cold.coverage.heads_checked, 16);
    assert_eq!(cold.coverage.pairs_checked, 120);
    // 4 heads edit contested.txt -> C(4, 2) = 6 conflicting pairs, 3 later heads have direct conflicts.
    assert_eq!(cold.pairs.iter().filter(|row| !row.result.clean).count(), 6);
    assert_eq!(
        cold.landing_order.as_ref().unwrap(),
        &LandingComparison {
            direct_conflicts: 3,
            landing_order_conflicts: 3,
            only_in_landing_order: 0,
            only_in_direct: 0,
        }
    );

    // Source repository must remain completely untouched (none of the synthetic tree OIDs exist).
    for row in &cold.pairs {
        let tree_oid = row.result.tree_oid.as_ref().unwrap();
        assert!(
            !Command::new("git")
                .current_dir(&dir)
                .args(["cat-file", "-e", tree_oid])
                .status()
                .unwrap()
                .success()
        );
    }

    // Re-running with a warm cache produces identical ordering, tree OIDs, and zero new writes.
    cache.writes.clear();
    let warm = rehearse(
        &dir,
        &trunk,
        &heads,
        RehearsalLimits::default(),
        Some(&mut cache),
        true,
    )
    .unwrap();
    assert!(cache.writes.is_empty());
    assert_eq!(warm.pairs.len(), cold.pairs.len());
    for (a, b) in warm.pairs.iter().zip(cold.pairs.iter()) {
        assert_eq!(a.left_commit, b.left_commit);
        assert_eq!(a.right_commit, b.right_commit);
        assert_eq!(a.result, b.result);
    }
    assert_eq!(warm.landing_order, cold.landing_order);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rehearsal_timeout_terminates_workers_promptly_and_caches_completed_pairs() {
    let dir = temp_dir("rehearsal-timeout-workers");
    let trunk = init_repo(&dir);
    let mut heads = Vec::new();
    for i in 0..24 {
        heads.push(edit_from(
            &dir,
            &trunk,
            &format!("f-{i}.txt"),
            &format!("body-{i}\n"),
        ));
    }

    // Compute ground truth first.
    let full = rehearse(
        &dir,
        &trunk,
        &heads,
        RehearsalLimits::default(),
        None,
        false,
    )
    .unwrap();
    assert!(full.coverage.complete());
    let truth: HashMap<(String, String), TrialMergeResult> = full
        .pairs
        .into_iter()
        .map(|row| ((row.left_commit, row.right_commit), row.result))
        .collect();

    // Run with a very tight budget so workers are interrupted promptly.
    let mut cache = MemoryCache::default();
    let started = std::time::Instant::now();
    let timed = rehearse(
        &dir,
        &trunk,
        &heads,
        RehearsalLimits {
            max_duration: Duration::from_millis(5),
            ..Default::default()
        },
        Some(&mut cache),
        false,
    )
    .unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "timed-out rehearsal took {elapsed:?} instead of terminating promptly"
    );
    assert!(timed.coverage.hit_time_limit);
    assert!(!timed.coverage.complete());

    // Every cached pair entry written before timeout must match ground truth exactly.
    for ((kind, left, right, _), result) in &cache.entries {
        if *kind == MergeKind::Pair {
            assert_eq!(
                truth.get(&(left.clone(), right.clone())),
                Some(result),
                "cached partial result mismatch for ({left}, {right})"
            );
        }
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn landing_order_reloads_gitattributes_when_landed_head_changes_rules() {
    // Case 1: Root .gitattributes added by head 1 enables merge=union for later heads.
    let dir = temp_dir("landing-attrs-add");
    let trunk = init_repo(&dir);
    let add_union = edit_from(&dir, &trunk, ".gitattributes", "hello.txt merge=union\n");
    let edit_a = edit_from(&dir, &trunk, "hello.txt", "line-a\n");
    let edit_b = edit_from(&dir, &trunk, "hello.txt", "line-b\n");
    let report = rehearse(
        &dir,
        &trunk,
        &[add_union, edit_a, edit_b],
        RehearsalLimits::default(),
        None,
        true,
    )
    .unwrap();
    assert!(report.coverage.complete());
    assert_eq!(
        report.landing_order.unwrap(),
        LandingComparison {
            direct_conflicts: 1,
            landing_order_conflicts: 0,
            only_in_landing_order: 0,
            only_in_direct: 1,
        }
    );
    fs::remove_dir_all(dir).unwrap();

    // Case 2: Nested sub/.gitattributes disabled by head 1 causes a landing-order-only conflict.
    let dir = temp_dir("landing-attrs-nested-remove");
    let base = init_repo(&dir);
    git_ok(&dir, &["checkout", "--detach", &base]);
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(dir.join("sub/.gitattributes"), "item.txt merge=union\n").unwrap();
    fs::write(dir.join("sub/item.txt"), "base\n").unwrap();
    git_ok(&dir, &["add", "sub"]);
    git_ok(&dir, &["commit", "-m", "add nested gitattributes"]);
    let trunk = git_ok(&dir, &["rev-parse", "HEAD"]);

    let remove_union = edit_from(&dir, &trunk, "sub/.gitattributes", "# removed\n");
    let edit_a = edit_from(&dir, &trunk, "sub/item.txt", "a\n");
    let edit_b = edit_from(&dir, &trunk, "sub/item.txt", "b\n");
    let report = rehearse(
        &dir,
        &trunk,
        &[remove_union, edit_a, edit_b],
        RehearsalLimits::default(),
        None,
        true,
    )
    .unwrap();
    assert!(report.coverage.complete());
    assert_eq!(
        report.landing_order.unwrap(),
        LandingComparison {
            direct_conflicts: 0,
            landing_order_conflicts: 1,
            only_in_landing_order: 1,
            only_in_direct: 0,
        }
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

fn snapshot_repo(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut entries = Vec::new();
    collect_files(dir, dir, &mut entries);
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out);
        } else {
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, fs::read(&path).unwrap()));
        }
    }
}

#[test]
fn user_checkout_and_hooks_stay_byte_identical_and_hostile_hooks_never_run() {
    let root = temp_dir("hostile");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let head = init_repo(&source);

    let marker = root.join("PWNED");
    let hook_path = source.join(".git/hooks/post-checkout");
    fs::write(
        &hook_path,
        format!("#!/bin/sh\necho pwn > \"{}\"\n", marker.display()),
    )
    .unwrap();
    git_ok(
        &source,
        &[
            "config",
            "core.fsmonitor",
            &format!("echo pwn > \"{}\"", marker.display()),
        ],
    );
    git_ok(
        &source,
        &[
            "config",
            "diff.external",
            &format!("echo pwn > \"{}\"", marker.display()),
        ],
    );

    let before = snapshot_repo(&source);

    let mirror = ManagedMirror::ensure_from_local(&data, "repo1", &source).unwrap();
    assert_eq!(mirror.rev_parse("HEAD").unwrap(), head);
    {
        let wt = mirror.create_worktree(&head).unwrap();
        assert!(wt.path().join("hello.txt").exists());
    }
    let after = snapshot_repo(&source);

    assert_eq!(before, after, "user repository was modified");
    assert!(!marker.exists(), "hostile hook or config executed");
    assert!(
        fs::read_dir(mirror.worktrees_dir())
            .unwrap()
            .next()
            .is_none()
    );

    let _ = fs::remove_dir_all(&root);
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
