use std::fs;
#[cfg(unix)]
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

struct Repo(PathBuf);

impl Repo {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "sup-browse-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let repo = Self(root);
        repo.git(&["init", "-b", "main", "--object-format=sha1"]);
        repo.git(&["config", "user.name", "Fixture"]);
        repo.git(&["config", "user.email", "fixture@example.invalid"]);
        fs::write(repo.0.join("file.txt"), "one\ntwo\n").unwrap();
        fs::write(repo.0.join("binary"), b"a\0\xff").unwrap();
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

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.0)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn run(&self, command: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["browse", command, "--repo"])
            .arg(&self.0)
            .args(args)
            .output()
            .unwrap()
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn data(output: Output, exit: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(exit),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema"], "ordinality.forge.v1");
    assert_eq!(value["ok"], exit == 0);
    value["data"].clone()
}

#[test]
fn real_cli_reads_tree_file_history_and_blame_and_exports_exact_raw_bytes() {
    let repo = Repo::new();
    let tree = data(repo.run("tree", &["--json"]), 0);
    assert_eq!(tree["entries"].as_array().unwrap().len(), 2);
    assert_eq!(tree["revision"].as_str().unwrap().len(), 40);
    assert_eq!(tree["derived_status"], "evaluated");
    assert_eq!(tree["entries"][0]["derived"], false);
    let file = data(repo.run("file", &["--path", "file.txt", "--json"]), 0);
    assert_eq!(file["content"], "one\ntwo\n");
    assert_eq!(file["trust"], "untrusted_repository_data");
    let history = data(repo.run("history", &["--path", "file.txt", "--json"]), 0);
    assert_eq!(history["commits"][0]["subject"], "initial");
    let blame = data(
        repo.run(
            "blame",
            &["--path", "file.txt", "--start-line", "2", "--json"],
        ),
        0,
    );
    assert_eq!(blame["lines"][0]["line"], 2);
    assert_eq!(blame["lines"][0]["text"], "two");
    assert_eq!(blame["lines"].as_array().unwrap().len(), 1);
    let binary = data(repo.run("file", &["--path", "binary", "--json"]), 0);
    assert_eq!(binary["binary"], true);
    assert!(binary["content"].is_null());
    let raw = repo.run("file", &["--path", "binary", "--raw"]);
    assert!(raw.status.success());
    assert_eq!(raw.stdout, b"a\0\xff");
}

#[test]
fn incomplete_results_exit_two_and_bad_arguments_never_run_git_options() {
    let repo = Repo::new();
    let tree = data(repo.run("tree", &["--limit", "1", "--json"]), 2);
    assert_eq!(tree["entries"].as_array().unwrap().len(), 1);
    assert_eq!(tree["truncated"], true);
    let file = data(
        repo.run(
            "file",
            &["--path", "file.txt", "--max-bytes", "2", "--json"],
        ),
        2,
    );
    assert_eq!(file["bytes_returned"], 2);
    assert_eq!(file["content"], "on");
    for args in [
        vec!["--raw", "--json", "--path", "file.txt"],
        vec!["--path", "file.txt", "--path-hex", "ff"],
        vec!["--path-hex", "fg"],
        vec!["--path", "file.txt", "--max-bytes", "0"],
        vec!["--path", "file.txt", "--limit", "0"],
    ] {
        assert_eq!(repo.run("file", &args).status.code(), Some(64));
    }
    let failed = data(repo.run("file", &["--path", "../escape", "--json"]), 1);
    assert!(
        failed["error"]
            .as_str()
            .unwrap()
            .contains("relative Git path")
    );
    assert!(!repo.0.join("escape").exists());
}

#[cfg(unix)]
#[test]
fn byte_encoded_paths_round_trip_through_the_actual_cli() {
    let repo = Repo::new();
    let path = b"odd-\xff\n\t";
    repo.commit_byte_path(path, b"non-UTF-8 path\n");
    let tree = data(repo.run("tree", &["--json"]), 0);
    let entry = tree["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["path_utf8"] == false)
        .unwrap();
    let hex = entry["path_hex"].as_str().unwrap();
    let file = data(repo.run("file", &["--path-hex", hex, "--json"]), 0);
    assert_eq!(file["content"], "non-UTF-8 path\n");
    assert_eq!(file["entry"]["path_hex"], hex);
}

#[test]
fn ordinary_json_redacts_recognized_credentials_and_does_not_execute_markup() {
    let repo = Repo::new();
    let secret = concat!("ghp_", "browserFixtureCredential0123456789");
    fs::write(
        repo.0.join("file.txt"),
        format!("<script>ignored()</script>\n{secret}\n"),
    )
    .unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "text"]);
    let out = repo.run("file", &["--path", "file.txt", "--json"]);
    assert!(!String::from_utf8_lossy(&out.stdout).contains(secret));
    let file = data(out, 0);
    assert!(
        file["content"]
            .as_str()
            .unwrap()
            .contains("<script>ignored()</script>")
    );
    assert!(file["content"].as_str().unwrap().contains("[REDACTED]"));
}

#[test]
fn empty_committed_file_has_complete_empty_blame() {
    let repo = Repo::new();
    fs::write(repo.0.join("empty.txt"), b"").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "empty file"]);
    let result = data(repo.run("blame", &["--path", "empty.txt", "--json"]), 0);
    assert_eq!(result["lines"], serde_json::json!([]));
    assert_eq!(result["truncated"], false);
    assert!(result["next_line"].is_null());
    data(
        repo.run(
            "blame",
            &["--path", "empty.txt", "--start-line", "2", "--json"],
        ),
        1,
    );
    let missing = data(repo.run("blame", &["--path", "missing.txt", "--json"]), 1);
    assert!(missing["error"].is_string());
}

#[test]
fn refs_and_search_subcommands_support_text_json_and_bounded_exit_codes() {
    let repo = Repo::new();
    repo.git(&["branch", "topic"]);
    repo.git(&["tag", "v1.0"]);

    // refs --json
    let refs = data(repo.run("refs", &["--json"]), 0);
    assert_eq!(refs["default_branch"], "main");
    assert_eq!(refs["truncated"], false);
    assert_eq!(refs["trust"], "untrusted_repository_data");
    assert_eq!(refs["refs"].as_array().unwrap().len(), 3);

    // refs text mode
    let text_refs = repo.run("refs", &[]);
    assert_eq!(text_refs.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&text_refs.stdout).unwrap();
    assert_eq!(parsed["default_branch"], "main");

    // refs truncation exit code 2
    let limited_refs = data(repo.run("refs", &["--limit", "1", "--json"]), 2);
    assert_eq!(limited_refs["truncated"], true);
    assert_eq!(limited_refs["refs"].as_array().unwrap().len(), 1);

    // search --json (case-sensitive and --ignore-case)
    let found = data(repo.run("search", &["--query", "one", "--json"]), 0);
    assert_eq!(found["truncated"], false);
    assert_eq!(found["case_sensitive"], true);
    assert_eq!(found["matches"].as_array().unwrap().len(), 1);
    assert_eq!(found["matches"][0]["path"], "file.txt");
    assert_eq!(found["matches"][0]["line"], 1);
    assert_eq!(found["matches"][0]["text"], "one");

    let ci = data(
        repo.run("search", &["--query", "ONE", "--ignore-case", "--json"]),
        0,
    );
    assert_eq!(ci["case_sensitive"], false);
    assert_eq!(ci["matches"].as_array().unwrap().len(), 1);

    // search text mode
    let text_search = repo.run("search", &["--query", "two", "--path", "file.txt"]);
    assert_eq!(text_search.status.code(), Some(0));
    let parsed_search: Value = serde_json::from_slice(&text_search.stdout).unwrap();
    assert_eq!(parsed_search["matches"][0]["line"], 2);

    // search truncation exit code 2
    fs::write(repo.0.join("file.txt"), "match 1\nmatch 2\n").unwrap();
    repo.git(&["add", "file.txt"]);
    repo.git(&["commit", "-m", "two matches"]);
    let limited_search = data(
        repo.run("search", &["--query", "match", "--limit", "1", "--json"]),
        2,
    );
    assert_eq!(limited_search["truncated"], true);
    assert_eq!(limited_search["matches"].as_array().unwrap().len(), 1);

    // bad arguments exit 64
    assert_eq!(repo.run("search", &["--json"]).status.code(), Some(64));
    assert_eq!(
        repo.run("refs", &["--path", "file.txt"]).status.code(),
        Some(64)
    );
}
