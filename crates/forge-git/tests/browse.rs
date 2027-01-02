use std::fs;
#[cfg(unix)]
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_git::browse::{BrowseLimits, RepositoryReader};

struct Repo(PathBuf);

impl Repo {
    fn new() -> Self {
        Self::with_format("sha1")
    }

    fn with_format(format: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "sup-browse-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let repo = Self(root);
        repo.git(&["init", "-b", "main", &format!("--object-format={format}")]);
        repo.git(&["config", "user.name", "Reader Test"]);
        repo.git(&["config", "user.email", "reader@example.invalid"]);
        fs::create_dir(repo.0.join("dir")).unwrap();
        fs::write(repo.0.join("dir/file.txt"), "one\ntwo\nthree\n").unwrap();
        fs::write(
            repo.0.join(".supremal.json"),
            r#"{"derived_files":[{"path":"dir/file.txt","rule":"add_differences","check":["{tool}/not-executed"]}]}"#,
        )
        .unwrap();
        repo.git(&["add", "."]);
        repo.git(&["commit", "-m", "initial"]);
        repo
    }

    #[cfg(unix)]
    fn git_input(&self, args: &[&str], bytes: &[u8]) -> String {
        let mut child = Command::new("git")
            .arg("-C")
            .arg(&self.0)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().into()
    }

    #[cfg(unix)]
    fn commit_byte_path(&self, path: &[u8], bytes: &[u8]) {
        // Git objects support byte names even on filesystems (such as APFS)
        // that refuse to create those names in a checkout.
        let blob = self.git_input(&["hash-object", "-w", "--stdin"], bytes);
        let mut record = format!("100644 {blob}\t").into_bytes();
        record.extend_from_slice(path);
        record.push(0);
        self.git_input(&["update-index", "-z", "--index-info"], &record);
        let tree = self.git_input(&["write-tree"], b"");
        let parent = self.git_input(&["rev-parse", "HEAD"], b"");
        let commit = self.git_input(
            &["commit-tree", &tree, "-p", &parent, "-m", "byte paths"],
            b"",
        );
        self.git(&["update-ref", "HEAD", &commit, &parent]);
    }

    fn git(&self, args: &[&str]) -> String {
        let output = Command::new("git")
            .arg("-C")
            .arg(&self.0)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().into()
    }

    fn reader(&self, revision: &str, limits: BrowseLimits) -> RepositoryReader {
        RepositoryReader::open(&self.0, revision, limits).unwrap()
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn reads_pinned_objects_history_blame_and_rules_without_changing_a_checkout() {
    let repo = Repo::new();
    let first = repo.git(&["rev-parse", "HEAD"]);
    let reader = repo.reader("main", BrowseLimits::default());
    repo.git(&["mv", "dir/file.txt", "renamed.txt"]);
    repo.git(&["commit", "-m", "rename"]);
    fs::write(repo.0.join("renamed.txt"), "dirty working copy").unwrap();
    fs::write(repo.0.join("untracked"), "preserve this").unwrap();
    let before = fs::read(repo.0.join(".git/index")).unwrap();
    let refs = repo.git(&["show-ref"]);
    assert_eq!(reader.revision(), first);
    let tree = reader.tree(b"dir").unwrap();
    assert_eq!(tree.items.len(), 1);
    assert_eq!(tree.items[0].path, b"dir/file.txt");
    assert!(!tree.truncated);
    assert_eq!(
        reader.file(b"dir/file.txt").unwrap().bytes,
        b"one\ntwo\nthree\n"
    );
    assert_eq!(
        reader.derived_paths().unwrap(),
        vec![b"dir/file.txt".to_vec()]
    );
    let blame = reader.blame(b"dir/file.txt", 1).unwrap();
    assert_eq!(blame.items.len(), 3);
    assert_eq!(blame.items[1].text, "two");
    assert!(blame.items.iter().all(|line| line.commit == first));
    assert!(!blame.truncated);
    let current = repo.reader("main", BrowseLimits::default());
    assert_eq!(
        current.file(b"renamed.txt").unwrap().bytes,
        b"one\ntwo\nthree\n"
    );
    let history = current.history(Some(b"renamed.txt")).unwrap();
    assert_eq!(history.items.len(), 2);
    assert_eq!(history.items[1].commit, first);
    assert_eq!(history.items[0].subject, "rename");
    assert_eq!(history.items[0].author, "Reader Test");
    let paged = repo.reader(
        "main",
        BrowseLimits {
            max_items: 1,
            ..BrowseLimits::default()
        },
    );
    assert!(paged.history(Some(b"renamed.txt")).unwrap().truncated);
    let older = paged.history_from(Some(b"renamed.txt"), 1).unwrap();
    assert_eq!(older.items[0].commit, first);
    assert!(!older.truncated);
    assert_eq!(fs::read(repo.0.join(".git/index")).unwrap(), before);
    assert_eq!(repo.git(&["show-ref"]), refs);
    assert_eq!(
        fs::read(repo.0.join("renamed.txt")).unwrap(),
        b"dirty working copy"
    );
    assert_eq!(
        fs::read(repo.0.join("untracked")).unwrap(),
        b"preserve this"
    );
}

#[test]
fn limits_are_explicit_and_never_turn_partial_records_into_complete_results() {
    let repo = Repo::new();
    let limits = BrowseLimits {
        max_items: 1,
        ..BrowseLimits::default()
    };
    let reader = repo.reader("HEAD", limits);
    assert!(reader.tree(b"").unwrap().truncated);
    let blame = reader.blame(b"dir/file.txt", 1).unwrap();
    assert_eq!(blame.items.len(), 1);
    assert!(blame.truncated);
    let reader = repo.reader(
        "HEAD",
        BrowseLimits {
            max_bytes: 4,
            ..limits
        },
    );
    let file = reader.file(b"dir/file.txt").unwrap();
    assert_eq!(file.bytes, b"one\n");
    assert!(file.truncated);
    let tree = reader.tree(b"").unwrap();
    assert!(tree.items.is_empty());
    assert!(tree.truncated);
    let history = reader.history(None).unwrap();
    assert!(history.items.is_empty());
    assert!(history.truncated);
    for path in [
        b"../file".as_slice(),
        b"/file",
        b"dir//file",
        b"dir/./file",
        b"x\0y",
    ] {
        assert!(reader.file(path).is_err());
    }
    assert!(reader.file(b"dir").is_err());
    assert!(reader.tree(b"dir/file.txt").is_err());
    assert!(RepositoryReader::open(&repo.0, "--output=escape", limits).is_err());
}

#[test]
fn bare_repositories_and_repository_subdirectories_use_root_relative_paths() {
    let repo = Repo::new();
    let subdir =
        RepositoryReader::open(&repo.0.join("dir"), "HEAD", BrowseLimits::default()).unwrap();
    assert_eq!(
        subdir.file(b"dir/file.txt").unwrap().bytes,
        b"one\ntwo\nthree\n"
    );
    assert_eq!(
        subdir.history(Some(b"dir/file.txt")).unwrap().items.len(),
        1
    );
    let bare = repo.0.join("copy.git");
    repo.git(&["clone", "--bare", ".", bare.to_str().unwrap()]);
    let reader = RepositoryReader::open(&bare, "HEAD", BrowseLimits::default()).unwrap();
    assert_eq!(
        reader.file(b"dir/file.txt").unwrap().bytes,
        b"one\ntwo\nthree\n"
    );
}

#[cfg(unix)]
#[test]
fn arbitrary_path_bytes_symlinks_and_hostile_textconv_are_read_as_objects() {
    use std::os::unix::fs::symlink;
    let repo = Repo::new();
    let path = b"dir/odd-\xff\n\t.txt";
    fs::write(repo.0.join("--output=unsafe"), b"literal option path").unwrap();
    let outside = repo.0.join("outside-secret");
    fs::write(&outside, "must not follow symlinks").unwrap();
    symlink(&outside, repo.0.join("link")).unwrap();
    fs::write(
        repo.0.join(".gitattributes"),
        "*.txt diff=hostile filter=hostile\n",
    )
    .unwrap();
    let marker = repo.0.join("executed");
    repo.git(&[
        "config",
        "diff.hostile.textconv",
        &format!("touch {}", marker.display()),
    ]);
    repo.git(&["add", "."]);
    repo.commit_byte_path(path, b"byte-path content\n");
    for setting in ["filter.hostile.clean", "filter.hostile.smudge"] {
        repo.git(&["config", setting, &format!("touch {}", marker.display())]);
    }
    let reader = repo.reader("HEAD", BrowseLimits::default());
    let tree = reader.tree(b"dir").unwrap();
    assert!(tree.items.iter().any(|entry| entry.path == path));
    assert_eq!(reader.file(path).unwrap().bytes, b"byte-path content\n");
    assert_eq!(
        reader.blame(path, 1).unwrap().items[0].text,
        "byte-path content"
    );
    assert_eq!(
        reader.file(b"--output=unsafe").unwrap().bytes,
        b"literal option path"
    );
    let link = reader.file(b"link").unwrap();
    assert_eq!(link.entry.mode, "120000");
    assert_eq!(link.bytes, outside.as_os_str().as_encoded_bytes());
    assert!(!marker.exists());
}

#[test]
fn replacements_cannot_change_the_contents_of_a_pinned_commit() {
    let repo = Repo::new();
    let first = repo.git(&["rev-parse", "HEAD"]);
    fs::write(repo.0.join("dir/file.txt"), "replacement\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "replacement"]);
    let second = repo.git(&["rev-parse", "HEAD"]);
    repo.git(&["replace", &first, &second]);
    let reader = repo.reader(&first, BrowseLimits::default());
    assert_eq!(
        reader.file(b"dir/file.txt").unwrap().bytes,
        b"one\ntwo\nthree\n"
    );
}

#[test]
fn partial_history_subjects_are_not_emitted_as_complete_commits() {
    let repo = Repo::new();
    repo.git(&[
        "commit",
        "--allow-empty",
        "-m",
        &"long subject ".repeat(100),
    ]);
    let reader = repo.reader(
        "HEAD",
        BrowseLimits {
            max_bytes: 100,
            ..BrowseLimits::default()
        },
    );
    let history = reader.history(None).unwrap();
    assert!(history.truncated);
    assert!(history.items.is_empty());
}

#[test]
fn sha256_repositories_return_complete_pinned_object_ids() {
    let repo = Repo::with_format("sha256");
    let reader = repo.reader("HEAD", BrowseLimits::default());
    assert_eq!(reader.revision().len(), 64);
    let file = reader.file(b"dir/file.txt").unwrap();
    assert_eq!(file.entry.oid.len(), 64);
    assert_eq!(file.bytes, b"one\ntwo\nthree\n");
    assert_eq!(reader.history(None).unwrap().items[0].commit.len(), 64);
    assert_eq!(
        reader.blame(b"dir/file.txt", 1).unwrap().items[0]
            .commit
            .len(),
        64
    );
}

#[test]
fn blame_metadata_ignores_dirty_mailmaps_and_local_revision_exclusions() {
    let repo = Repo::new();
    let original = repo.git(&["rev-parse", "HEAD"]);
    fs::write(repo.0.join("dir/file.txt"), "changed\ntwo\nthree\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "second"]);
    let current = repo.git(&["rev-parse", "HEAD"]);
    fs::write(repo.0.join(".git/info/grafts"), format!("{current}\n")).unwrap();
    fs::write(
        repo.0.join(".mailmap"),
        "Uncommitted Identity <changed@example.invalid> Reader Test <reader@example.invalid>\n",
    )
    .unwrap();
    let ignored = repo.0.join("ignored-revisions");
    fs::write(&ignored, format!("{current}\n")).unwrap();
    repo.git(&["config", "blame.ignoreRevsFile", ignored.to_str().unwrap()]);
    let blame = repo
        .reader("HEAD", BrowseLimits::default())
        .blame(b"dir/file.txt", 1)
        .unwrap();
    assert_eq!(
        repo.reader("HEAD", BrowseLimits::default())
            .history(None)
            .unwrap()
            .items
            .len(),
        2
    );
    assert_eq!(blame.items[0].commit, current);
    assert_eq!(blame.items[0].summary, "second");
    assert_eq!(blame.items[1].commit, original);
    assert!(blame.items.iter().all(|line| line.author == "Reader Test"));
}

#[test]
fn combined_rev_parse_resolves_root_nested_subdirectory_and_bare_repos() {
    let repo = Repo::new();
    let nested = repo.0.join("a/b/c");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("leaf.txt"), "leaf\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "nested"]);
    let head = repo.git(&["rev-parse", "HEAD"]);

    let root_reader = RepositoryReader::open(&repo.0, "HEAD", BrowseLimits::default()).unwrap();
    assert_eq!(root_reader.revision(), head);
    assert_eq!(
        root_reader.file(b"a/b/c/leaf.txt").unwrap().bytes,
        b"leaf\n"
    );

    let nested_reader = RepositoryReader::open(&nested, "HEAD", BrowseLimits::default()).unwrap();
    assert_eq!(nested_reader.revision(), head);
    assert_eq!(
        nested_reader.file(b"dir/file.txt").unwrap().bytes,
        b"one\ntwo\nthree\n"
    );
    assert_eq!(
        nested_reader.file(b"a/b/c/leaf.txt").unwrap().bytes,
        b"leaf\n"
    );

    let bare = repo.0.join("nested-bare.git");
    repo.git(&["clone", "--bare", ".", bare.to_str().unwrap()]);
    let bare_reader = RepositoryReader::open(&bare, "HEAD", BrowseLimits::default()).unwrap();
    assert_eq!(bare_reader.revision(), head);
    assert_eq!(
        bare_reader.file(b"a/b/c/leaf.txt").unwrap().bytes,
        b"leaf\n"
    );
}

#[test]
fn unfiltered_history_from_paginates_with_git_skip() {
    let repo = Repo::new();
    let c1 = repo.git(&["rev-parse", "HEAD"]);
    repo.git(&["commit", "--allow-empty", "-m", "second"]);
    let c2 = repo.git(&["rev-parse", "HEAD"]);
    repo.git(&["commit", "--allow-empty", "-m", "third"]);
    let c3 = repo.git(&["rev-parse", "HEAD"]);
    repo.git(&["commit", "--allow-empty", "-m", "fourth"]);
    let c4 = repo.git(&["rev-parse", "HEAD"]);

    let reader = repo.reader(
        "HEAD",
        BrowseLimits {
            max_items: 2,
            ..BrowseLimits::default()
        },
    );

    let page0 = reader.history_from(None, 0).unwrap();
    assert_eq!(
        page0
            .items
            .iter()
            .map(|e| e.commit.as_str())
            .collect::<Vec<_>>(),
        vec![c4.as_str(), c3.as_str()]
    );
    assert!(page0.truncated);

    let page1 = reader.history_from(None, 1).unwrap();
    assert_eq!(
        page1
            .items
            .iter()
            .map(|e| e.commit.as_str())
            .collect::<Vec<_>>(),
        vec![c3.as_str(), c2.as_str()]
    );
    assert!(page1.truncated);

    let page2 = reader.history_from(None, 2).unwrap();
    assert_eq!(
        page2
            .items
            .iter()
            .map(|e| e.commit.as_str())
            .collect::<Vec<_>>(),
        vec![c2.as_str(), c1.as_str()]
    );
    assert!(!page2.truncated);

    let past_end = reader.history_from(None, 10).unwrap();
    assert!(past_end.items.is_empty());
    assert!(!past_end.truncated);
}

#[test]
fn blame_empty_file_fallback_handles_empty_missing_and_directory_paths() {
    let repo = Repo::new();
    fs::write(repo.0.join("empty.txt"), b"").unwrap();
    repo.git(&["add", "empty.txt"]);
    repo.git(&["commit", "-m", "add empty file"]);

    let reader = repo.reader("HEAD", BrowseLimits::default());
    let empty = reader.blame(b"empty.txt", 1).unwrap();
    assert!(empty.items.is_empty());
    assert!(!empty.truncated);

    assert!(reader.blame(b"empty.txt", 2).is_err());
    assert!(reader.blame(b"missing.txt", 1).is_err());
    assert!(reader.blame(b"dir", 1).is_err());
}

#[test]
fn derived_paths_for_tree_and_batched_file_handle_present_absent_truncated_and_invalid_configs() {
    let repo = Repo::new();
    // Add a file that sorts before ".supremal.json" so a max_items=1 root tree
    // truncates before ".supremal.json" appears in the page.
    fs::write(repo.0.join("!first.txt"), "first\n").unwrap();
    repo.git(&["add", "!first.txt"]);
    repo.git(&["commit", "-m", "add first"]);

    let full_reader = repo.reader("HEAD", BrowseLimits::default());
    let full_root = full_reader.tree(b"").unwrap();
    assert!(!full_root.truncated);
    assert_eq!(
        full_reader.derived_paths_for_tree(b"", &full_root).unwrap(),
        vec![b"dir/file.txt".to_vec()]
    );

    let limited_reader = repo.reader(
        "HEAD",
        BrowseLimits {
            max_items: 1,
            ..BrowseLimits::default()
        },
    );
    let truncated_root = limited_reader.tree(b"").unwrap();
    assert!(truncated_root.truncated);
    assert_eq!(truncated_root.items.len(), 1);
    assert_eq!(truncated_root.items[0].path, b"!first.txt");
    assert_eq!(
        limited_reader
            .derived_paths_for_tree(b"", &truncated_root)
            .unwrap(),
        vec![b"dir/file.txt".to_vec()]
    );

    let (blob, derived) = full_reader
        .file_with_derived_paths(b"dir/file.txt")
        .unwrap();
    assert_eq!(blob.bytes, b"one\ntwo\nthree\n");
    assert_eq!(derived.unwrap(), vec![b"dir/file.txt".to_vec()]);

    let (cfg_blob, cfg_derived) = full_reader
        .file_with_derived_paths(b".supremal.json")
        .unwrap();
    assert!(!cfg_blob.bytes.is_empty());
    assert_eq!(cfg_derived.unwrap(), vec![b"dir/file.txt".to_vec()]);

    // Remove .supremal.json: non-truncated root tree and batched file resolve empty rules.
    repo.git(&["rm", ".supremal.json"]);
    repo.git(&["commit", "-m", "remove config"]);
    let absent_reader = repo.reader("HEAD", BrowseLimits::default());
    let absent_root = absent_reader.tree(b"").unwrap();
    assert!(!absent_root.truncated);
    assert!(
        absent_reader
            .derived_paths_for_tree(b"", &absent_root)
            .unwrap()
            .is_empty()
    );
    let (blob, derived) = absent_reader
        .file_with_derived_paths(b"dir/file.txt")
        .unwrap();
    assert_eq!(blob.bytes, b"one\ntwo\nthree\n");
    assert!(derived.unwrap().is_empty());

    // Invalid .supremal.json must not fail the file read itself.
    fs::write(repo.0.join(".supremal.json"), "not valid json").unwrap();
    repo.git(&["add", ".supremal.json"]);
    repo.git(&["commit", "-m", "invalid config"]);
    let invalid_reader = repo.reader("HEAD", BrowseLimits::default());
    let (blob, derived) = invalid_reader
        .file_with_derived_paths(b"dir/file.txt")
        .unwrap();
    assert_eq!(blob.bytes, b"one\ntwo\nthree\n");
    assert!(derived.is_err());

    // Directory named .supremal.json with a nested file must report derived error.
    repo.git(&["rm", ".supremal.json"]);
    fs::create_dir(repo.0.join(".supremal.json")).unwrap();
    fs::write(repo.0.join(".supremal.json/inside.txt"), "inside\n").unwrap();
    repo.git(&["add", ".supremal.json/inside.txt"]);
    repo.git(&["commit", "-m", "config directory"]);
    let dir_reader = repo.reader("HEAD", BrowseLimits::default());
    let (blob, derived) = dir_reader
        .file_with_derived_paths(b".supremal.json/inside.txt")
        .unwrap();
    assert_eq!(blob.bytes, b"inside\n");
    assert!(derived.is_err());
}
