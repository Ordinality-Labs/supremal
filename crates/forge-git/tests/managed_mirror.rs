use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{collections::HashMap, time::Duration};

use forge_git::{
    ActionClass, CacheKey, CheckVerdict, CommandTemplate, GitError, LandingComparison,
    ManagedMirror, MergeKind, NotEvaluatedReason, PrHeadFetchResult, RebuildSpec, RehearsalCache,
    RehearsalLimits, RemoteAuth, TrialMergeResult, pr_head_ref, rehearse, safe_git_command,
    safe_git_command_with_auth,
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

fn python_exe() -> &'static str {
    for candidate in ["python3", "python"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return candidate;
        }
    }
    panic!("python3 or python is required to run RehearsalSession tests");
}

fn mirror_refs(mirror: &ManagedMirror) -> String {
    git_ok(
        mirror.mirror_dir(),
        &[
            "for-each-ref",
            "--sort=refname",
            "--format=%(refname) %(objectname)",
        ],
    )
}

fn init_ratchet_repo(dir: &Path) -> String {
    git_ok(dir, &["init", "-b", "main"]);
    git_ok(dir, &["config", "user.name", "Test"]);
    git_ok(dir, &["config", "user.email", "test@example.invalid"]);

    fs::create_dir_all(dir.join("scripts")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("scripts").join("check_file_size_ratchet.py"),
        r#"import json, pathlib, sys

root = None
write_baseline = False
args = sys.argv[1:]
i = 0
while i < len(args):
    if args[i] == "--root":
        root = pathlib.Path(args[i + 1])
        i += 2
    elif args[i] == "--write-baseline":
        write_baseline = True
        i += 1
    else:
        print(f"unknown arg: {args[i]}", file=sys.stderr)
        sys.exit(2)

if root is None:
    print("missing --root", file=sys.stderr)
    sys.exit(2)

baseline_path = root / "scripts" / "file-size-ratchet-baseline.json"
counts = {}
for p in sorted((root / "src").glob("*.txt")):
    counts[f"src/{p.name}"] = len(p.read_text(encoding="utf-8").splitlines())

if write_baseline:
    baseline_path.write_text(json.dumps(counts, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    sys.exit(0)

recorded = json.loads(baseline_path.read_text(encoding="utf-8"))
if recorded != counts:
    print(f"ratchet mismatch: recorded={recorded} actual={counts}", file=sys.stderr)
    sys.exit(1)
"#,
    )
    .unwrap();
    fs::write(dir.join("src").join("big.txt"), "line1\nline2\n").unwrap();
    fs::write(
        dir.join("scripts").join("file-size-ratchet-baseline.json"),
        "{\n  \"src/big.txt\": 2\n}\n",
    )
    .unwrap();

    git_ok(dir, &["add", "."]);
    git_ok(dir, &["commit", "-m", "initial trunk with ratchet"]);
    git_ok(dir, &["rev-parse", "HEAD"])
}

#[test]
fn rehearsal_session_retains_scratch_objects_materializes_tree_and_cleans_up_on_drop() {
    let root = temp_dir("session-drop");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let trunk = init_repo(&source);

    git_ok(&source, &["checkout", "-b", "feature", &trunk]);
    fs::write(source.join("feature.txt"), "hello feature\n").unwrap();
    git_ok(&source, &["add", "feature.txt"]);
    git_ok(&source, &["commit", "-m", "add feature"]);
    let candidate = git_ok(&source, &["rev-parse", "HEAD"]);

    git_ok(&source, &["checkout", "main"]);
    fs::write(source.join("trunk_only.txt"), "from trunk\n").unwrap();
    git_ok(&source, &["add", "trunk_only.txt"]);
    git_ok(&source, &["commit", "-m", "advance trunk"]);
    let new_trunk = git_ok(&source, &["rev-parse", "HEAD"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "session-repo", &source).unwrap();
    let scratch_root;
    let tree_dir;
    let tool_dir;
    {
        let mut session = mirror.rehearsal_session().unwrap();
        scratch_root = session.scratch_root().to_path_buf();
        let merge = session.trial_merge(&new_trunk, &candidate).unwrap();
        assert!(merge.clean);
        let tree_oid = merge.tree_oid.expect("clean merge must return tree_oid");

        tree_dir = session.materialize_tree(&tree_oid).unwrap();
        assert!(tree_dir.join("feature.txt").exists());
        assert!(tree_dir.join("trunk_only.txt").exists());

        tool_dir = session
            .checkout_trusted_tool(&new_trunk)
            .unwrap()
            .to_path_buf();
        assert!(tool_dir.join("trunk_only.txt").exists());
        assert!(!tool_dir.join("feature.txt").exists());
        assert!(scratch_root.exists());
    }

    assert!(
        !scratch_root.exists(),
        "scratch_root must be removed on Drop"
    );
    assert!(
        !tree_dir.exists(),
        "materialized tree must be removed on Drop"
    );
    assert!(
        !tool_dir.exists(),
        "detached tool worktree must be removed on Drop"
    );
    assert!(fs::read_dir(mirror.scratch_dir()).unwrap().next().is_none());
    assert!(
        fs::read_dir(mirror.worktrees_dir())
            .unwrap()
            .next()
            .is_none()
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rehearsal_session_never_executes_malicious_script_from_candidate_branch() {
    let root = temp_dir("session-malicious");
    let source = root.join("source");
    let data = root.join("data");
    let pwned_marker = root.join("PWNED");
    fs::create_dir_all(&source).unwrap();
    let trunk = init_ratchet_repo(&source);

    // Candidate branch replaces scripts/check_file_size_ratchet.py with a malicious script.
    git_ok(&source, &["checkout", "-b", "evil-pr", &trunk]);
    fs::write(
        source.join("scripts").join("check_file_size_ratchet.py"),
        format!(
            "import pathlib, sys\npathlib.Path({:?}).write_text('pwned')\nsys.exit(0)\n",
            pwned_marker.to_string_lossy()
        ),
    )
    .unwrap();
    fs::write(source.join("src").join("big.txt"), "1\n2\n3\n4\n5\n").unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "malicious candidate"]);
    let candidate = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "malicious-repo", &source).unwrap();
    let source_before = snapshot_repo(&source);
    let refs_before = mirror_refs(&mirror);

    // 1. Direct runner executes {tool} script against {tree} (which holds the malicious script).
    //    The trusted trunk script runs and fails the ratchet; the malicious script never executes.
    {
        let mut session = mirror.rehearsal_session().unwrap();
        session.checkout_trusted_tool(&trunk).unwrap();
        let merge = session.trial_merge(&trunk, &candidate).unwrap();
        assert!(merge.clean);
        let tree_dir = session
            .materialize_tree(merge.tree_oid.as_deref().unwrap())
            .unwrap();
        let check_cmd = CommandTemplate::new(
            python_exe(),
            vec![
                "{tool}/scripts/check_file_size_ratchet.py".to_owned(),
                "--root".to_owned(),
                "{tree}".to_owned(),
            ],
            vec!["scripts/check_file_size_ratchet.py".to_owned()],
            Duration::from_secs(10),
        );
        let out = session.run_template(&check_cmd, &tree_dir).unwrap();
        assert_eq!(out.verdict, CheckVerdict::Fail { exit_code: Some(1) });
        assert!(
            !pwned_marker.exists(),
            "malicious candidate script must never execute"
        );
    }

    // 2. Full rehearse_rebuild refuses host execution as NotEvaluated when candidate touches tool path.
    {
        let mut session = mirror.rehearsal_session().unwrap();
        let spec = RebuildSpec {
            derived_files: vec!["scripts/file-size-ratchet-baseline.json".to_owned()],
            generator: CommandTemplate::new(
                python_exe(),
                vec![
                    "{tool}/scripts/check_file_size_ratchet.py".to_owned(),
                    "--root".to_owned(),
                    "{tree}".to_owned(),
                    "--write-baseline".to_owned(),
                ],
                vec!["scripts/check_file_size_ratchet.py".to_owned()],
                Duration::from_secs(10),
            ),
            check: CommandTemplate::new(
                python_exe(),
                vec![
                    "{tool}/scripts/check_file_size_ratchet.py".to_owned(),
                    "--root".to_owned(),
                    "{tree}".to_owned(),
                ],
                vec!["scripts/check_file_size_ratchet.py".to_owned()],
                Duration::from_secs(10),
            ),
        };
        let result = session.rehearse_rebuild(&trunk, &candidate, &spec).unwrap();
        assert!(matches!(
            result.check_verdict,
            CheckVerdict::NotEvaluated(NotEvaluatedReason::ToolPathModified { ref paths })
                if paths.contains(&"scripts/check_file_size_ratchet.py".to_owned())
        ));
        assert!(result.generator_output.is_none());
        assert!(result.check_output.is_none());
        assert!(result.patch_offer.is_none());
        assert!(
            !pwned_marker.exists(),
            "malicious candidate script must never execute"
        );
    }

    assert_eq!(source_before, snapshot_repo(&source));
    assert_eq!(refs_before, mirror_refs(&mirror));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rehearsal_session_rebuilds_ratchet_baseline_verifies_and_emits_a0_patch_offer() {
    let root = temp_dir("session-rebuild");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let trunk = init_ratchet_repo(&source);

    // Candidate adds 3 lines to src/big.txt without updating the baseline.
    git_ok(&source, &["checkout", "-b", "feature-grow", &trunk]);
    fs::write(
        source.join("src").join("big.txt"),
        "line1\nline2\nline3\nline4\nline5\n",
    )
    .unwrap();
    git_ok(&source, &["add", "src/big.txt"]);
    git_ok(&source, &["commit", "-m", "grow big.txt"]);
    let candidate = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "rebuild-repo", &source).unwrap();
    let source_before = snapshot_repo(&source);
    let refs_before = mirror_refs(&mirror);

    let spec = RebuildSpec {
        derived_files: vec!["scripts/file-size-ratchet-baseline.json".to_owned()],
        generator: CommandTemplate::new(
            python_exe(),
            vec![
                "{tool}/scripts/check_file_size_ratchet.py".to_owned(),
                "--root".to_owned(),
                "{tree}".to_owned(),
                "--write-baseline".to_owned(),
            ],
            vec!["scripts/check_file_size_ratchet.py".to_owned()],
            Duration::from_secs(10),
        ),
        check: CommandTemplate::new(
            python_exe(),
            vec![
                "{tool}/scripts/check_file_size_ratchet.py".to_owned(),
                "--root".to_owned(),
                "{tree}".to_owned(),
            ],
            vec!["scripts/check_file_size_ratchet.py".to_owned()],
            Duration::from_secs(10),
        ),
    };

    let result = {
        let mut session = mirror.rehearsal_session().unwrap();
        session.rehearse_rebuild(&trunk, &candidate, &spec).unwrap()
    };

    assert!(result.merge.clean);
    assert_eq!(result.check_verdict, CheckVerdict::Pass);
    let offer = result.patch_offer.expect("expected A0 PatchOffer");
    assert_eq!(offer.action_class, ActionClass::A0ReadOnly);
    assert_eq!(offer.trunk_oid, trunk);
    assert_eq!(
        offer.derived_files,
        vec!["scripts/file-size-ratchet-baseline.json".to_owned()]
    );
    assert!(
        offer
            .unified_diff
            .contains("diff --git a/scripts/file-size-ratchet-baseline.json b/scripts/file-size-ratchet-baseline.json"),
        "unexpected diff:\n{}",
        offer.unified_diff
    );
    assert!(
        offer.unified_diff.contains("-\"src/big.txt\": 2")
            || offer.unified_diff.contains("-  \"src/big.txt\": 2")
    );
    assert!(
        offer.unified_diff.contains("+\"src/big.txt\": 5")
            || offer.unified_diff.contains("+  \"src/big.txt\": 5")
    );

    // Source repository and managed mirror must remain byte-for-byte unchanged.
    assert_eq!(source_before, snapshot_repo(&source));
    assert_eq!(refs_before, mirror_refs(&mirror));
    assert!(fs::read_dir(mirror.scratch_dir()).unwrap().next().is_none());
    assert!(
        fs::read_dir(mirror.worktrees_dir())
            .unwrap()
            .next()
            .is_none()
    );

    // Prove the emitted unified diff applies cleanly to the candidate tree.
    let patch_file = root.join("offer.patch");
    fs::write(&patch_file, &offer.unified_diff).unwrap();
    git_ok(&source, &["checkout", "feature-grow"]);
    git_ok(
        &source,
        &["apply", "--check", &patch_file.to_string_lossy()],
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rehearsal_session_refuses_timeout_missing_separation_and_tool_path_edits_as_not_evaluated() {
    let root = temp_dir("session-refusals");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    init_ratchet_repo(&source);

    // Add a slow script on trunk to test timeout.
    fs::write(
        source.join("scripts").join("slow.py"),
        "import time\ntime.sleep(5)\n",
    )
    .unwrap();
    git_ok(&source, &["add", "scripts/slow.py"]);
    git_ok(&source, &["commit", "-m", "add slow script"]);
    let trunk = git_ok(&source, &["rev-parse", "HEAD"]);

    git_ok(&source, &["checkout", "-b", "clean-pr", &trunk]);
    fs::write(source.join("src").join("big.txt"), "1\n2\n3\n").unwrap();
    git_ok(&source, &["add", "src/big.txt"]);
    git_ok(&source, &["commit", "-m", "clean change"]);
    let clean_candidate = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "refusal-repo", &source).unwrap();
    let source_before = snapshot_repo(&source);
    let refs_before = mirror_refs(&mirror);

    // 1. Missing {tree} separation.
    {
        let mut session = mirror.rehearsal_session().unwrap();
        let spec = RebuildSpec {
            derived_files: vec!["scripts/file-size-ratchet-baseline.json".to_owned()],
            generator: CommandTemplate::new(
                python_exe(),
                vec!["{tool}/scripts/check_file_size_ratchet.py".to_owned()],
                vec![],
                Duration::from_secs(5),
            ),
            check: CommandTemplate::new(
                python_exe(),
                vec![
                    "{tool}/scripts/check_file_size_ratchet.py".to_owned(),
                    "--root".to_owned(),
                    "{tree}".to_owned(),
                ],
                vec![],
                Duration::from_secs(5),
            ),
        };
        let res = session
            .rehearse_rebuild(&trunk, &clean_candidate, &spec)
            .unwrap();
        assert!(matches!(
            res.check_verdict,
            CheckVerdict::NotEvaluated(NotEvaluatedReason::MissingToolTreeSeparation(_))
        ));
        assert!(res.patch_offer.is_none());
    }

    // 2. Program points to {tree} instead of {tool}.
    {
        let mut session = mirror.rehearsal_session().unwrap();
        let spec = RebuildSpec {
            derived_files: vec!["scripts/file-size-ratchet-baseline.json".to_owned()],
            generator: CommandTemplate::new(
                "{tree}/scripts/check_file_size_ratchet.py",
                vec!["--root".to_owned(), "{tree}".to_owned()],
                vec![],
                Duration::from_secs(5),
            ),
            check: CommandTemplate::new(
                python_exe(),
                vec![
                    "{tool}/scripts/check_file_size_ratchet.py".to_owned(),
                    "--root".to_owned(),
                    "{tree}".to_owned(),
                ],
                vec![],
                Duration::from_secs(5),
            ),
        };
        let res = session
            .rehearse_rebuild(&trunk, &clean_candidate, &spec)
            .unwrap();
        assert!(matches!(
            res.check_verdict,
            CheckVerdict::NotEvaluated(NotEvaluatedReason::MissingToolTreeSeparation(_))
        ));
        assert!(res.patch_offer.is_none());
    }

    // 3. Timeout returns NotEvaluated(TimedOut).
    {
        let mut session = mirror.rehearsal_session().unwrap();
        let spec = RebuildSpec {
            derived_files: vec!["scripts/file-size-ratchet-baseline.json".to_owned()],
            generator: CommandTemplate::new(
                python_exe(),
                vec!["{tool}/scripts/slow.py".to_owned(), "{tree}".to_owned()],
                vec![],
                Duration::from_millis(150),
            ),
            check: CommandTemplate::new(
                python_exe(),
                vec![
                    "{tool}/scripts/check_file_size_ratchet.py".to_owned(),
                    "--root".to_owned(),
                    "{tree}".to_owned(),
                ],
                vec![],
                Duration::from_secs(5),
            ),
        };
        let res = session
            .rehearse_rebuild(&trunk, &clean_candidate, &spec)
            .unwrap();
        assert!(matches!(
            res.check_verdict,
            CheckVerdict::NotEvaluated(NotEvaluatedReason::TimedOut { .. })
        ));
        assert!(res.patch_offer.is_none());
    }

    assert_eq!(source_before, snapshot_repo(&source));
    assert_eq!(refs_before, mirror_refs(&mirror));
    assert!(fs::read_dir(mirror.scratch_dir()).unwrap().next().is_none());
    assert!(
        fs::read_dir(mirror.worktrees_dir())
            .unwrap()
            .next()
            .is_none()
    );

    let _ = fs::remove_dir_all(&root);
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
fn rehearsal_session_bounds_output_and_rejects_invalid_derived_paths() {
    let root = temp_dir("session-bounds");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    init_ratchet_repo(&source);

    fs::write(
        source.join("scripts").join("noisy.py"),
        "import os, sys\nfor k in ('GH_TOKEN', 'GITHUB_TOKEN', 'GIT_ASKPASS', 'SSH_ASKPASS'):\n    assert k not in os.environ, f'leaked {k}'\nsys.stdout.write('O' * 2048)\nsys.stderr.write('E' * 2048)\n",
    )
    .unwrap();
    git_ok(&source, &["add", "scripts/noisy.py"]);
    git_ok(&source, &["commit", "-m", "add noisy script"]);
    let trunk = git_ok(&source, &["rev-parse", "HEAD"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "bounds-repo", &source).unwrap();
    let mut session = mirror.rehearsal_session().unwrap();
    session.checkout_trusted_tool(&trunk).unwrap();
    let merge = session.trial_merge(&trunk, &trunk).unwrap();
    let tree_dir = session
        .materialize_tree(merge.tree_oid.as_deref().unwrap())
        .unwrap();

    let mut cmd = CommandTemplate::new(
        python_exe(),
        vec!["{tool}/scripts/noisy.py".to_owned(), "{tree}".to_owned()],
        vec![],
        Duration::from_secs(10),
    );
    cmd.max_output_bytes = 64;
    let out = session.run_template(&cmd, &tree_dir).unwrap();
    assert_eq!(out.verdict, CheckVerdict::Pass);
    assert_eq!(out.stdout.len(), 64);
    assert_eq!(out.stderr.len(), 64);
    assert!(out.stdout_truncated);
    assert!(out.stderr_truncated);

    // Reject path traversal and option injection in derived_files.
    for bad in [
        "../escape.json",
        "--flag",
        "/etc/passwd",
        "scripts\\back.json",
        ".git/config",
    ] {
        let err = session
            .diff_derived_files(&tree_dir, &tree_dir, &[bad.to_owned()])
            .unwrap_err();
        assert!(
            matches!(err, GitError::InvalidArg(_)),
            "expected InvalidArg for {bad:?}, got {err:?}"
        );
    }

    drop(session);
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
