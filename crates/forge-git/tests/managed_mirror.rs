use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::culprit::{MAX_REPAIR_CANDIDATES, RepairOutcome};
use forge_core::trunk::CheckVerdict;
use forge_git::{GitError, ManagedMirror, OpenPrHead};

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
        mirror.changed_files("--help", "HEAD"),
        Err(GitError::InvalidArg(_))
    ));
    assert!(matches!(
        mirror.fetch_pull_request_head("--upload-pack=evil", 1),
        Err(GitError::InvalidArg(_))
    ));
    assert!(matches!(
        mirror.fetch_pull_request_head("origin", 0),
        Err(GitError::InvalidArg(_))
    ));
    assert!(matches!(
        mirror.fetch_ref(
            "origin",
            "refs/pull/1/head:refs/heads/main",
            "refs/pull/1/head"
        ),
        Err(GitError::InvalidArg(_))
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn changed_files_reports_added_modified_deleted_renamed_and_space_paths_from_merge_base() {
    let root = temp_dir("changed-files");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    // Base commit with files to modify, delete, rename, and keep.
    git_ok(&source, &["init", "-b", "main"]);
    git_ok(&source, &["config", "user.name", "Test"]);
    git_ok(&source, &["config", "user.email", "test@example.invalid"]);
    fs::create_dir_all(source.join("dir with spaces")).unwrap();
    fs::write(source.join("modify.txt"), "v1\n").unwrap();
    fs::write(source.join("delete.txt"), "gone\n").unwrap();
    fs::write(
        source.join("old_name.txt"),
        "stable content for rename detection across lines\nline 2\nline 3\n",
    )
    .unwrap();
    fs::write(source.join("dir with spaces/space file.txt"), "before\n").unwrap();
    fs::write(source.join("trunk_only.txt"), "base\n").unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "base"]);
    let base = git_ok(&source, &["rev-parse", "HEAD"]);

    // PR branch from base: add, modify, delete, rename, and edit path with spaces.
    git_ok(&source, &["checkout", "-b", "pr-branch", &base]);
    fs::write(source.join("added.txt"), "new\n").unwrap();
    fs::write(source.join("modify.txt"), "v2\n").unwrap();
    fs::remove_file(source.join("delete.txt")).unwrap();
    fs::rename(
        source.join("old_name.txt"),
        source.join("dir with spaces/renamed file.txt"),
    )
    .unwrap();
    fs::write(source.join("dir with spaces/space file.txt"), "after\n").unwrap();
    git_ok(&source, &["add", "-A"]);
    git_ok(&source, &["commit", "-m", "pr changes"]);
    let pr_head = git_ok(&source, &["rev-parse", "HEAD"]);

    // Advance trunk AFTER pr-branch forked with an unrelated commit.
    git_ok(&source, &["checkout", "main"]);
    fs::write(source.join("trunk_only.txt"), "advanced on trunk\n").unwrap();
    fs::write(source.join("unrelated_trunk_file.txt"), "trunk\n").unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "advance trunk"]);
    let trunk_tip = git_ok(&source, &["rev-parse", "HEAD"]);

    let before = snapshot_repo(&source);
    let mirror = ManagedMirror::ensure_from_local(&data, "diff-repo", &source).unwrap();
    let changed = mirror.changed_files(&trunk_tip, &pr_head).unwrap();

    // Must include added, modified, deleted, BOTH old and new rename paths,
    // and space-containing paths — and must NOT include unrelated trunk commits.
    assert_eq!(
        changed,
        vec![
            "added.txt",
            "delete.txt",
            "dir with spaces/renamed file.txt",
            "dir with spaces/space file.txt",
            "modify.txt",
            "old_name.txt",
        ]
    );
    assert!(!changed.iter().any(|p| p == "trunk_only.txt"));
    assert!(!changed.iter().any(|p| p == "unrelated_trunk_file.txt"));
    assert_eq!(before, snapshot_repo(&source), "source repo was modified");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn changed_files_handles_over_100_files_without_pagination_truncation() {
    let root = temp_dir("large-pr");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let trunk = init_repo(&source);

    git_ok(&source, &["checkout", "-b", "large-pr", &trunk]);
    fs::create_dir_all(source.join("many")).unwrap();
    for i in 0..120 {
        fs::write(
            source.join(format!("many/file_{i:03}.txt")),
            format!("{i}\n"),
        )
        .unwrap();
    }
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "add 120 files"]);
    let pr_head = git_ok(&source, &["rev-parse", "HEAD"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "large", &source).unwrap();
    let changed = mirror.changed_files(&trunk, &pr_head).unwrap();
    assert_eq!(changed.len(), 120);
    assert!(changed.contains(&"many/file_000.txt".to_owned()));
    assert!(changed.contains(&"many/file_119.txt".to_owned()));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fetch_pull_request_head_fetches_into_bare_mirror_without_modifying_source() {
    let root = temp_dir("pr-fetch");
    let remote_work = root.join("remote-work");
    let remote_bare = root.join("remote.git");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&remote_work).unwrap();

    let trunk = init_repo(&remote_work);
    git_ok(
        &root,
        &[
            "clone",
            "--bare",
            &remote_work.to_string_lossy(),
            &remote_bare.to_string_lossy(),
        ],
    );
    git_ok(
        &root,
        &[
            "clone",
            &remote_bare.to_string_lossy(),
            &source.to_string_lossy(),
        ],
    );

    // Create a PR commit on remote_work and push it ONLY to refs/pull/42/head on remote_bare.
    git_ok(&remote_work, &["checkout", "-b", "pr-42", &trunk]);
    fs::write(remote_work.join("fix.txt"), "repaired\n").unwrap();
    git_ok(&remote_work, &["add", "fix.txt"]);
    git_ok(&remote_work, &["commit", "-m", "fix failing file"]);
    let pr_oid = git_ok(&remote_work, &["rev-parse", "HEAD"]);
    git_ok(
        &remote_work,
        &[
            "push",
            &remote_bare.to_string_lossy(),
            "HEAD:refs/pull/42/head",
        ],
    );

    let before_source = snapshot_repo(&source);
    let mirror = ManagedMirror::ensure_from_local(&data, "fetch-repo", &source).unwrap();

    // Commit is not in the local mirror yet.
    assert!(!mirror.has_commit(&pr_oid).unwrap());
    assert!(mirror.changed_files(&trunk, &pr_oid).is_err());

    // Targeted fetch pulls refs/pull/42/head into the bare mirror only.
    let fetched = mirror
        .ensure_pull_request_head(&remote_bare.to_string_lossy(), 42, Some(&pr_oid))
        .unwrap();
    assert_eq!(fetched, pr_oid);
    assert!(mirror.has_commit(&pr_oid).unwrap());
    assert_eq!(
        mirror.changed_files(&trunk, &pr_oid).unwrap(),
        vec!["fix.txt"]
    );

    // Subsequent ensure_pull_request_head succeeds offline even with an unreachable remote.
    let offline = mirror
        .ensure_pull_request_head("/nonexistent/offline-remote.git", 42, Some(&pr_oid))
        .unwrap();
    assert_eq!(offline, pr_oid);

    // User's source checkout stayed byte-identical.
    assert_eq!(before_source, snapshot_repo(&source));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn integrated_repair_discovery_orders_by_commit_time_fetches_missing_caps_at_20_and_reports_incomplete()
 {
    let root = temp_dir("repair-flow");
    let remote_work = root.join("remote-work");
    let remote_bare = root.join("remote.git");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&remote_work).unwrap();

    init_repo(&remote_work);
    git_ok(&remote_work, &["checkout", "main"]);
    fs::write(remote_work.join("broken.rs"), "fn broken() {}\n").unwrap();
    git_ok(&remote_work, &["add", "broken.rs"]);
    git_ok(&remote_work, &["commit", "-m", "break trunk"]);
    let broken_trunk = git_ok(&remote_work, &["rev-parse", "HEAD"]);

    git_ok(
        &root,
        &[
            "clone",
            "--bare",
            &remote_work.to_string_lossy(),
            &remote_bare.to_string_lossy(),
        ],
    );
    git_ok(
        &root,
        &[
            "clone",
            &remote_bare.to_string_lossy(),
            &source.to_string_lossy(),
        ],
    );

    // PR 5091: older commit touching broken.rs, but has a newer updated_at (e.g. comment).
    git_ok(&source, &["checkout", "-b", "pr-5091", &broken_trunk]);
    fs::write(source.join("broken.rs"), "fn still_broken() {}\n").unwrap();
    git_ok(&source, &["add", "broken.rs"]);
    git_ok(&source, &["commit", "-m", "old attempt"]);
    let oid_5091 = git_ok(&source, &["rev-parse", "HEAD"]);

    // PR 5092: newer commit ONLY on remote refs/pull/5092/head, renames broken.rs -> fixed.rs.
    git_ok(&remote_work, &["checkout", "-b", "pr-5092", &broken_trunk]);
    fs::rename(remote_work.join("broken.rs"), remote_work.join("fixed.rs")).unwrap();
    git_ok(&remote_work, &["add", "-A"]);
    git_ok(&remote_work, &["commit", "-m", "rename broken file to fix"]);
    let oid_5092 = git_ok(&remote_work, &["rev-parse", "HEAD"]);
    git_ok(
        &remote_work,
        &[
            "push",
            &remote_bare.to_string_lossy(),
            "HEAD:refs/pull/5092/head",
        ],
    );

    // PR 9999: newest commit, touches unrelated file only.
    git_ok(&source, &["checkout", "-b", "pr-9999", &broken_trunk]);
    fs::write(source.join("hello.txt"), "unrelated\n").unwrap();
    git_ok(&source, &["add", "hello.txt"]);
    git_ok(&source, &["commit", "-m", "unrelated"]);
    let oid_9999 = git_ok(&source, &["rev-parse", "HEAD"]);

    // Create 22 older matching PRs to verify the 20-candidate cap.
    let mut open_prs = vec![
        OpenPrHead {
            pr_number: 5091,
            head_oid: oid_5091.clone(),
            committed_at: Some("2025-12-30T17:38:00Z".to_owned()),
            updated_at: Some("2025-12-30T19:00:00Z".to_owned()),
        },
        OpenPrHead {
            pr_number: 5092,
            head_oid: oid_5092.clone(),
            committed_at: Some("2025-12-30T17:41:00Z".to_owned()),
            updated_at: Some("2025-12-30T17:41:00Z".to_owned()),
        },
        OpenPrHead {
            pr_number: 9999,
            head_oid: oid_9999.clone(),
            committed_at: Some("2025-12-30T18:00:00Z".to_owned()),
            updated_at: Some("2025-12-30T18:00:00Z".to_owned()),
        },
    ];
    for i in 0..22_u64 {
        open_prs.push(OpenPrHead {
            pr_number: 1000 + i,
            head_oid: oid_5091.clone(),
            committed_at: Some(format!("2025-12-30T16:{i:02}:00Z")),
            updated_at: None,
        });
    }

    let mirror = ManagedMirror::ensure_from_local(&data, "repair-repo", &source).unwrap();
    let remote_str = remote_bare.to_string_lossy().into_owned();

    // Verify order, remote fetch of 5092, rename matching, 20-candidate cap, and find_repair selection.
    let mut tested_order = Vec::new();
    let result = mirror
        .find_repair_candidate(
            &broken_trunk,
            &open_prs,
            &["./broken.rs"],
            Some(&remote_str),
            |candidate| {
                tested_order.push(candidate.pr_number);
                if candidate.pr_number == 5092 {
                    CheckVerdict::Pass
                } else {
                    CheckVerdict::Fail
                }
            },
        )
        .unwrap();

    assert!(result.prepared.complete);
    assert_eq!(result.prepared.matching_count, MAX_REPAIR_CANDIDATES);
    assert_eq!(
        result.outcome,
        RepairOutcome::Found {
            pr_number: 5092,
            revision: oid_5092.as_str(),
        }
    );
    // 9999 was skipped (didn't touch broken.rs), 5092 was tested first (before 5091 despite 5091's newer updated_at).
    assert_eq!(tested_order, vec![5092]);

    // Missing commit with no remote (offline) must report incomplete coverage, never touches_failing_file: false.
    let missing_prs = vec![OpenPrHead {
        pr_number: 7777,
        head_oid: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        committed_at: Some("2025-12-30T18:05:00Z".to_owned()),
        updated_at: None,
    }];
    let incomplete = mirror
        .prepare_repair_candidates(&broken_trunk, &missing_prs, &["broken.rs"], None)
        .unwrap();
    assert!(!incomplete.complete);
    assert_eq!(incomplete.unevaluated.len(), 1);
    assert_eq!(incomplete.unevaluated[0].pr_number, 7777);
    assert!(incomplete.candidates.is_empty());

    let _ = fs::remove_dir_all(&root);
}
