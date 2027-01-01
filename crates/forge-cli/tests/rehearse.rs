use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Repo(PathBuf);

impl Repo {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "sup-cli-rehearse-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        let repo = Self(path);
        repo.git(&["init", "-b", "main"]);
        repo.git(&["config", "user.name", "Test"]);
        repo.git(&["config", "user.email", "test@example.invalid"]);
        repo.git(&["commit", "--allow-empty", "-m", "Base"]);
        repo
    }

    fn git(&self, args: &[&str]) {
        let output = Command::new("git")
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn branch(&self, name: &str, content: &str) {
        self.git(&["checkout", "-b", name, "main"]);
        fs::write(self.0.join("path.txt"), content).unwrap();
        self.git(&["add", "path.txt"]);
        self.git(&["commit", "-m", name]);
    }

    fn run(&self, command: &str, args: &[&str], exit_code: i32) -> Output {
        run(&self.0, command, args, exit_code)
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(repo: &Path, command: &str, args: &[&str], exit_code: i32) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .arg(command)
        .arg("--repo")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(exit_code),
        "stdout: {}; stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn json(out: &Output, command: &str, ok: bool) -> Value {
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["schema"], "ordinality.forge.v1");
    assert_eq!(value["command"], command);
    assert_eq!(value["ok"], ok);
    value["data"].clone()
}

#[test]
fn diff_renders_both_modes_and_since_review_summary() {
    let repo = Repo::new();
    fs::write(repo.0.join("counts"), "old\n").unwrap();
    fs::write(repo.0.join(".supremal.json"), r#"{"derived_files":[{"path":"counts","rule":"add_differences","check":["{tool}/check"]}]}"#).unwrap();
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-m", "Configure rules"]);
    fs::write(repo.0.join("counts"), "new\n").unwrap();
    repo.git(&["commit", "-am", "Update counts"]);
    let normal = ["--base", "HEAD~", "--head", "HEAD"];
    let output = repo.run("diff", &[&normal[..], &["--json"]].concat(), 0);
    let data = json(&output, "diff", true);
    assert_eq!(data["mode"], "unified");
    assert_eq!(data["files"][0]["hunks"][0]["lines"][1]["text"], "new");
    assert_eq!(data["files"][0]["derived_rule"], "add_differences");
    let output = repo.run(
        "diff",
        &[&normal[..], &["--mode", "split", "--json"]].concat(),
        0,
    );
    let data = json(&output, "diff", true);
    assert_eq!(data["mode"], "split");
    assert_eq!(
        data["files"][0]["hunks"][0]["rows"][0]["left"]["text"],
        "old"
    );
    assert_eq!(
        data["files"][0]["hunks"][0]["rows"][0]["right"]["text"],
        "new"
    );
    let output = repo.run("diff", &normal, 0);
    assert!(String::from_utf8_lossy(&output.stdout).contains("[collapsed: add_differences]"));
    let output = repo.run(
        "diff",
        &[
            &normal[..],
            &["--since-base", "HEAD~", "--since-head", "HEAD"],
        ]
        .concat(),
        0,
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "Nothing changed since last review"
    );

    let output = repo.run(
        "diff",
        &[&normal[..], &["--since-head", "HEAD", "--json"]].concat(),
        64,
    );
    assert!(
        json(&output, "diff", false)["error"]
            .as_str()
            .unwrap()
            .contains("Usage: sup diff")
    );
    let output = repo.run(
        "diff",
        &["--base", "missing", "--head", "HEAD", "--json"],
        1,
    );
    assert!(json(&output, "diff", false)["error"].is_string());
}

#[test]
fn refresh_resolves_head_from_current_checkout_when_reopening_mirror() {
    let repo = Repo::new();
    repo.branch("conflicting", "branch\n");
    repo.git(&["switch", "main"]);
    fs::write(repo.0.join("path.txt"), "trunk\n").unwrap();
    repo.git(&["add", "path.txt"]);
    repo.git(&["commit", "-m", "trunk"]);

    let data_dir = repo.0.join("refresh data");
    let refresh = || {
        let out = Command::new(env!("CARGO_BIN_EXE_sup"))
            .arg("refresh")
            .arg(&repo.0)
            .arg(&data_dir)
            .args(["main", "HEAD", "near", "no-incident"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        json(&out, "refresh", true)
    };
    assert_eq!(refresh()["reason"], "clean_text_merge");
    repo.git(&["switch", "conflicting"]);
    let packet = refresh();
    assert_eq!(packet["status"], "agent_packet");
    assert_eq!(
        packet["untrusted_conflict_paths"],
        serde_json::json!(["path.txt"])
    );
}

#[test]
fn rehearsal_discovers_heads_caches_pairs_and_surfaces_queue_guidance() {
    let repo = Repo::new();
    repo.branch("first", "first\n");
    repo.branch("second", "second\n");
    let db = repo.0.join("rehearsal SQLite.db");
    let db = db.to_str().unwrap();
    let args = ["--json", "--db", db, "--landing-order"];
    let data = json(&repo.run("rehearse", &args, 0), "rehearse", true);
    assert_eq!(data["status"], "conflicts");
    assert_eq!(data["coverage"]["heads_checked"], 2);
    assert_eq!(data["coverage"]["pairs_checked"], 1);
    assert_eq!(data["pairs"][0]["conflict_paths"][0], "path.txt");
    assert_eq!(data["landing_order"]["direct_conflicts"], 1);
    assert_eq!(data["landing_order"]["landing_order_conflicts"], 1);
    assert_eq!(
        data,
        json(&repo.run("rehearse", &args, 0), "rehearse", true)
    );
    let text = String::from_utf8(repo.run("rehearse", &["--landing-order"], 0).stdout).unwrap();
    assert!(text.contains("Rehearsal: conflicts"));
    assert!(text.contains("path.txt"));
    assert!(text.contains("1 direct, 1 sequential"));

    let queue = ["--head", "second", "--head", "first", "--db", db];
    let text = String::from_utf8(repo.run("next", &queue, 0).stdout).unwrap();
    assert!(text.contains("first: Will conflict with a change ahead of it."));
    let mut args = queue.to_vec();
    args.push("--json");
    let data = json(&repo.run("next", &args, 0), "next", true);
    assert_eq!(data["items"][0]["reason_code"], "queued_or_running");
    assert_eq!(data["items"][1]["reason_code"], "queued_sibling_conflict");
    assert_eq!(data["items"][1]["do_not_push"], true);
    args.extend(["--limit", "1"]);
    let data = json(&repo.run("next", &args, 2), "next", false);
    assert_eq!(data["shown"], 1);
}

fn python_bin() -> &'static str {
    static PYTHON: OnceLock<&'static str> = OnceLock::new();
    PYTHON.get_or_init(|| {
        ["python3", "python"]
            .into_iter()
            .find(|program| {
                Command::new(program)
                    .arg("--version")
                    .output()
                    .is_ok_and(|out| out.status.success())
            })
            .expect("python3 or python is required for Ordinality rehearsal tests")
    })
}

fn run_with_mock_ord(repo: &Repo, scenario: &str, args: &[&str], exit_code: i32) -> Output {
    let python = python_bin();
    fs::write(
        repo.0.join("mock_ord.py"),
        include_str!("../../forge-git/tests/mock_ord.py"),
    )
    .unwrap();
    #[cfg(windows)]
    let shim = repo.0.join("ord.cmd");
    #[cfg(unix)]
    let shim = repo.0.join("ord");
    #[cfg(windows)]
    let body = format!("@echo off\r\n{python} mock_ord.py {scenario} %*\r\n");
    #[cfg(unix)]
    let body = format!("#!/bin/sh\nexec {python} mock_ord.py {scenario} \"$@\"\n");
    fs::write(&shim, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_ORD_BIN", &shim)
        .args(["rehearse", "--repo"])
        .arg(&repo.0)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(exit_code),
        "stdout: {}; stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

#[test]
fn empty_plain_git_rehearsal_with_zero_budget_is_complete() {
    let repo = Repo::new();
    let report = json(
        &run_with_mock_ord(&repo, "plain", &["--json", "--timeout-secs", "0"], 0),
        "rehearse",
        true,
    );
    assert_eq!(report["status"], "clean_text_merge");
    assert_eq!(report["coverage"]["heads_total"], 0);
    assert!(report.get("ord_rehearsal_incomplete_reason").is_none());
}

#[test]
fn git_time_limit_skips_ordinality() {
    let repo = Repo::new();
    repo.branch("first", "first\n");
    let report = json(
        &run_with_mock_ord(&repo, "unknown", &["--json", "--timeout-secs", "0"], 2),
        "rehearse",
        false,
    );
    assert_eq!(report["status"], "incomplete");
    assert_eq!(report["coverage"]["hit_time_limit"], true);
    assert!(report.get("ord_rehearsal_incomplete_reason").is_none());
}

fn repo_with_clean_git_pair() -> Repo {
    let repo = Repo::new();
    repo.branch("first", "first\n");
    repo.git(&["checkout", "-b", "second", "main"]);
    fs::write(repo.0.join("other.txt"), "other\n").unwrap();
    repo.git(&["add", "other.txt"]);
    repo.git(&["commit", "-m", "second"]);
    repo
}

#[test]
fn plain_git_omits_ordinality_fields() {
    let repo = Repo::new();
    repo.branch("first", "first\n");
    let plain = json(
        &run_with_mock_ord(&repo, "plain", &["--json"], 0),
        "rehearse",
        true,
    );
    assert!(plain.get("ord_rehearsal").is_none());
    assert!(plain.get("disagreements").is_none());
}

#[test]
fn shows_ordinality_alongside_git_only_for_colocated_repositories() {
    let repo = repo_with_clean_git_pair();
    let data = json(
        &run_with_mock_ord(&repo, "colocated", &["--json"], 0),
        "rehearse",
        true,
    );
    assert_eq!(data["status"], "conflicts");
    assert_eq!(data["pairs"][0]["clean"], true);
    assert_eq!(data["ord_rehearsal"][0]["outcome"]["status"], "conflict");
    assert_eq!(data["disagreements"][0]["kind"], "git_clean_vcs_conflict");
    assert_eq!(data["disagreements"][0]["ord"]["paths"][0], "a.txt");
}

#[test]
fn ordinality_conflict_prevents_a_clean_text_summary() {
    let repo = repo_with_clean_git_pair();
    let text = String::from_utf8(run_with_mock_ord(&repo, "colocated", &[], 0).stdout).unwrap();
    let summary = text.lines().next().unwrap();
    assert!(!summary.starts_with("Rehearsal: clean text merge"));
    assert!(summary.starts_with("Rehearsal: Git clean text merge, Ordinality reported conflicts"));
    assert!(text.contains("Ordinality rehearsal: 1 pair(s)."));
    assert!(text.contains("Git clean; ord conflict (a.txt)."));
}

#[test]
fn ordinality_with_no_eligible_pairs_returns_empty_comparison() {
    let repo = Repo::new();
    repo.branch("first", "first\n");
    let empty = json(
        &run_with_mock_ord(&repo, "colocated", &["--json", "--head", "first"], 0),
        "rehearse",
        true,
    );
    assert_eq!(empty["ord_rehearsal"], serde_json::json!([]));
    assert_eq!(empty["disagreements"], serde_json::json!([]));
}

#[test]
fn missing_ordinality_verdicts_mark_the_report_incomplete() {
    let repo = repo_with_clean_git_pair();
    let incomplete = json(
        &run_with_mock_ord(&repo, "pair-incomplete", &["--json"], 2),
        "rehearse",
        false,
    );
    assert_eq!(incomplete["status"], "incomplete");
    assert_eq!(incomplete["coverage"]["complete"], true);
    assert_eq!(incomplete["disagreements"][0]["kind"], "engine_error");
}

#[test]
fn sup_refuses_unknown_ordinality_schema() {
    let repo = Repo::new();
    repo.branch("first", "first\n");
    let unknown = json(
        &run_with_mock_ord(&repo, "unknown", &["--json"], 1),
        "rehearse",
        false,
    );
    assert!(
        unknown["error"]
            .as_str()
            .unwrap()
            .contains("ordinality.cli.v2")
    );
}

#[test]
fn discovery_skips_unrelated_local_branches() {
    let repo = Repo::new();
    repo.branch("open", "open\n");
    repo.git(&["checkout", "--orphan", "orphan", "main"]);
    repo.git(&["commit", "--allow-empty", "-m", "Unrelated"]);
    let data = json(&repo.run("rehearse", &["--json"], 0), "rehearse", true);
    assert_eq!(data["coverage"]["heads_total"], 1);
    assert_eq!(data["trunk"][0]["right"], "open");
    let data = json(
        &repo.run("rehearse", &["--head", "orphan", "--json"], 1),
        "rehearse",
        false,
    );
    assert!(
        data["error"]
            .as_str()
            .unwrap()
            .contains("unrelated histories")
    );
}

#[test]
fn discovery_does_not_count_already_merged_branches_against_head_limit() {
    let repo = Repo::new();
    repo.git(&["branch", "already-merged"]);
    repo.git(&["commit", "--allow-empty", "-m", "Move trunk"]);
    repo.branch("open", "open\n");
    let data = json(
        &repo.run("rehearse", &["--max-heads", "1", "--json"], 0),
        "rehearse",
        true,
    );
    assert_eq!(data["coverage"]["heads_total"], 1);
    assert_eq!(data["trunk"][0]["right"], "open");
}

#[test]
fn next_json_errors_keep_the_queue_envelope() {
    let repo = Repo::new();
    for (args, code) in [
        (&["--head", "missing-ref", "--json"][..], 74),
        (&["--head", "--json"][..], 64),
    ] {
        let data = json(&repo.run("next", args, code), "next", false);
        assert_eq!(data["items"], serde_json::json!([]));
        assert_eq!(data["total"], 0);
        assert_eq!(data["shown"], 0);
        assert_eq!(data["partial"], true);
        assert!(data["error"].is_string());
    }
}

#[test]
fn rehearsal_distinguishes_clean_incomplete_and_errors() {
    let repo = Repo::new();
    let empty = json(&repo.run("rehearse", &["--json"], 0), "rehearse", true);
    assert_eq!(empty["status"], "clean_text_merge");
    assert_eq!(empty["coverage"]["heads_total"], 0);
    repo.branch("one", "first\n");
    let text = String::from_utf8(repo.run("rehearse", &[], 0).stdout).unwrap();
    assert!(text.contains("clean text merge"));
    assert!(!text.contains("compatible"));
    for (flag, coverage) in [
        ("--max-heads", "hit_head_limit"),
        ("--timeout-secs", "hit_time_limit"),
    ] {
        let data = json(
            &repo.run("rehearse", &[flag, "0", "--json"], 2),
            "rehearse",
            false,
        );
        assert_eq!(data["status"], "incomplete");
        assert_eq!(data["coverage"]["heads_checked"], 0);
        assert_eq!(data["coverage"][coverage], true);
        assert_eq!(data["coverage"]["complete"], false);
    }
    let bad_db = repo.0.join("not-a-db");
    fs::create_dir(&bad_db).unwrap();
    for (args, exit) in [
        (&["--max-heads", "many", "--json"][..], 64),
        (&["--head", "not-a-revision", "--json"][..], 74),
        (&["--db", bad_db.to_str().unwrap(), "--json"][..], 1),
    ] {
        let data = json(&repo.run("rehearse", args, exit), "rehearse", false);
        assert!(data["error"].is_string());
    }
    run(&repo.0.join("absent"), "rehearse", &[], 74);
}

struct RemoteFixture {
    root: PathBuf,
    source: PathBuf,
    remote: PathBuf,
    data_dir: PathBuf,
}

impl RemoteFixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "sup-cli-remote-pr-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let source = root.join("source");
        let remote = root.join("remote.git");
        let fork = root.join("fork");
        let data_dir = root.join("data");
        fs::create_dir_all(&source).unwrap();

        let git = |dir: &Path, args: &[&str]| {
            let output = Command::new("git")
                .current_dir(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {:?} in {}: {}",
                args,
                dir.display(),
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        };

        git(&source, &["init", "-b", "main"]);
        git(&source, &["config", "user.name", "Test"]);
        git(&source, &["config", "user.email", "test@example.invalid"]);
        fs::write(source.join("trunk_file.txt"), "base\n").unwrap();
        fs::write(source.join("shared.txt"), "base\n").unwrap();
        git(&source, &["add", "."]);
        git(&source, &["commit", "-m", "Base"]);
        let base = git(&source, &["rev-parse", "HEAD"]);

        // Advance main on source so PR 11 (based on `base`) will conflict with trunk.
        fs::write(source.join("trunk_file.txt"), "trunk-update\n").unwrap();
        git(&source, &["add", "trunk_file.txt"]);
        git(&source, &["commit", "-m", "Trunk advance"]);

        git(
            &root,
            &[
                "clone",
                "--bare",
                source.to_str().unwrap(),
                remote.to_str().unwrap(),
            ],
        );
        git(
            &source,
            &["remote", "add", "origin", remote.to_str().unwrap()],
        );

        // Clone a separate fork and publish PRs only as refs/pull/<n>/head on the remote.
        git(
            &root,
            &["clone", remote.to_str().unwrap(), fork.to_str().unwrap()],
        );
        git(&fork, &["config", "user.name", "Fork Author"]);
        git(&fork, &["config", "user.email", "fork@example.invalid"]);

        // PR 11: conflicts with trunk on trunk_file.txt.
        git(&fork, &["checkout", "-b", "pr-11", &base]);
        fs::write(fork.join("trunk_file.txt"), "pr-11-change\n").unwrap();
        git(&fork, &["add", "trunk_file.txt"]);
        git(&fork, &["commit", "-m", "PR 11"]);
        git(&fork, &["push", "origin", "HEAD:refs/pull/11/head"]);

        // PR 12: clean against trunk, conflicts with PR 13 on shared.txt.
        git(&fork, &["checkout", "-b", "pr-12", "main"]);
        fs::write(fork.join("shared.txt"), "from-pr-12\n").unwrap();
        git(&fork, &["add", "shared.txt"]);
        git(&fork, &["commit", "-m", "PR 12"]);
        git(&fork, &["push", "origin", "HEAD:refs/pull/12/head"]);

        // PR 13: clean against trunk, conflicts with PR 12 on shared.txt.
        git(&fork, &["checkout", "-b", "pr-13", "main"]);
        fs::write(fork.join("shared.txt"), "from-pr-13\n").unwrap();
        git(&fork, &["add", "shared.txt"]);
        git(&fork, &["commit", "-m", "PR 13"]);
        git(&fork, &["push", "origin", "HEAD:refs/pull/13/head"]);

        // PR 14: independent file, clean against trunk and all other PRs.
        git(&fork, &["checkout", "-b", "pr-14", "main"]);
        fs::write(fork.join("extra.txt"), "from-pr-14\n").unwrap();
        git(&fork, &["add", "extra.txt"]);
        git(&fork, &["commit", "-m", "PR 14"]);
        git(&fork, &["push", "origin", "HEAD:refs/pull/14/head"]);

        Self {
            root,
            source,
            remote,
            data_dir,
        }
    }

    fn show_refs(&self) -> String {
        let out = Command::new("git")
            .current_dir(&self.source)
            .args(["show-ref"])
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    }
}

impl Drop for RemoteFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn remote_pr_rehearsal_fetches_fork_prs_detects_conflicts_caches_and_preserves_source_repo() {
    let fixture = RemoteFixture::new();
    let refs_before = fixture.show_refs();
    let db = fixture.root.join("rehearsal.db");
    let data_dir = fixture.data_dir.to_str().unwrap();
    let db_str = db.to_str().unwrap();

    // Named remote `origin` resolves to fixture.remote without touching source checkout.
    let args = [
        "--pr",
        "11",
        "--pr",
        "12",
        "--pr",
        "13",
        "--pr",
        "14",
        "--remote",
        "origin",
        "--data-dir",
        data_dir,
        "--db",
        db_str,
        "--json",
    ];
    let data = json(
        &run(&fixture.source, "rehearse", &args, 0),
        "rehearse",
        true,
    );
    assert_eq!(data["status"], "conflicts");
    assert_eq!(data["coverage"]["heads_checked"], 4);
    assert_eq!(data["coverage"]["complete"], true);
    assert_eq!(data["missing_prs"], serde_json::json!([]));

    let trunk_rows = data["trunk"].as_array().unwrap();
    let pr11 = trunk_rows
        .iter()
        .find(|row| row["right"] == "pr#11")
        .unwrap();
    assert_eq!(pr11["clean"], false);
    assert_eq!(
        pr11["conflict_paths"],
        serde_json::json!(["trunk_file.txt"])
    );

    let pair_rows = data["pairs"].as_array().unwrap();
    let conflict_pair = pair_rows
        .iter()
        .find(|row| {
            (row["left"] == "pr#12" && row["right"] == "pr#13")
                || (row["left"] == "pr#13" && row["right"] == "pr#12")
        })
        .unwrap();
    assert_eq!(conflict_pair["clean"], false);
    assert_eq!(
        conflict_pair["conflict_paths"],
        serde_json::json!(["shared.txt"])
    );

    // Re-running with the same SQLite --db reuses cached rehearsal verdicts identically.
    assert_eq!(
        data,
        json(
            &run(&fixture.source, "rehearse", &args, 0),
            "rehearse",
            true
        )
    );

    // Human-readable output labels PRs as pr#<N>.
    let text_args = [
        "--pr",
        "11",
        "--pr",
        "12",
        "--pr",
        "13",
        "--remote",
        "origin",
        "--data-dir",
        data_dir,
    ];
    let text = String::from_utf8(run(&fixture.source, "rehearse", &text_args, 0).stdout).unwrap();
    assert!(text.contains("Rehearsal: conflicts."));
    assert!(text.contains("Trunk vs pr#11: trunk_file.txt"));
    assert!(text.contains("shared.txt"));

    // Source repository refs remain completely untouched.
    assert_eq!(refs_before, fixture.show_refs());
}

#[test]
fn missing_remote_pr_ref_reports_missing_and_exits_incomplete() {
    let fixture = RemoteFixture::new();
    let remote = fixture.remote.to_str().unwrap();
    let data_dir = fixture.data_dir.to_str().unwrap();

    let json_args = [
        "--pr",
        "12",
        "--pr",
        "999",
        "--remote",
        remote,
        "--data-dir",
        data_dir,
        "--json",
    ];
    let data = json(
        &run(&fixture.source, "rehearse", &json_args, 2),
        "rehearse",
        false,
    );
    assert_eq!(data["status"], "incomplete");
    assert_eq!(data["coverage"]["complete"], false);
    assert_eq!(data["missing_prs"], serde_json::json!([999]));

    let text_args = [
        "--pr",
        "12",
        "--pr",
        "999",
        "--remote",
        remote,
        "--data-dir",
        data_dir,
    ];
    let text = String::from_utf8(run(&fixture.source, "rehearse", &text_args, 2).stdout).unwrap();
    assert!(text.contains("Rehearsal: incomplete."));
    assert!(text.contains("Missing pull request refs: pr#999."));

    // `sup next` also reports missing PR refs and exits EXIT_INCOMPLETE (2).
    let next_data = json(&run(&fixture.source, "next", &json_args, 2), "next", false);
    assert_eq!(next_data["partial"], true);
    assert_eq!(next_data["missing_prs"], serde_json::json!([999]));
    let next_text = String::from_utf8(run(&fixture.source, "next", &text_args, 2).stdout).unwrap();
    assert!(next_text.contains("Missing pull request refs: pr#999."));
}

#[test]
fn next_routes_remote_pr_flags_and_ranks_with_local_candidates() {
    let fixture = RemoteFixture::new();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&fixture.source)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success());
    };
    git(&["checkout", "-b", "local-a", "main"]);
    fs::write(fixture.source.join("shared.txt"), "from-local-a\n").unwrap();
    git(&["add", "shared.txt"]);
    git(&["commit", "-m", "local-a"]);
    git(&["checkout", "main"]);

    let remote = fixture.remote.to_str().unwrap();
    let data_dir = fixture.data_dir.to_str().unwrap();
    let args = [
        "--head",
        "local-a",
        "--pr",
        "12",
        "--pr",
        "14",
        "--remote",
        remote,
        "--data-dir",
        data_dir,
        "--json",
    ];
    let data = json(&run(&fixture.source, "next", &args, 0), "next", true);
    assert_eq!(data["total"], 3);
    assert_eq!(data["partial"], false);
    assert_eq!(data["missing_prs"], serde_json::json!([]));
    assert_eq!(data["items"][0]["change"], "local-a");
    assert_eq!(data["items"][0]["reason_code"], "queued_or_running");
    assert_eq!(data["items"][1]["change"], "pr#12");
    assert_eq!(data["items"][1]["reason_code"], "queued_sibling_conflict");
    assert_eq!(data["items"][1]["do_not_push"], true);
    assert_eq!(data["items"][2]["change"], "pr#14");
    assert_eq!(data["items"][2]["reason_code"], "queued_or_running");

    // Also verify `sup next --pr <n> --remote <remote>` works without `--head`.
    let remote_only = [
        "--pr",
        "12",
        "--pr",
        "13",
        "--remote",
        remote,
        "--data-dir",
        data_dir,
        "--json",
    ];
    let data = json(&run(&fixture.source, "next", &remote_only, 0), "next", true);
    assert_eq!(data["items"][0]["change"], "pr#12");
    assert_eq!(data["items"][1]["change"], "pr#13");
    assert_eq!(data["items"][1]["reason_code"], "queued_sibling_conflict");
}

#[test]
fn remote_pr_errors_fail_cleanly_and_redact_credentials() {
    let fixture = RemoteFixture::new();
    let data_dir = fixture.data_dir.to_str().unwrap();

    // --open-prs without --profile is a usage error (64).
    let data = json(
        &run(&fixture.source, "rehearse", &["--open-prs", "--json"], 64),
        "rehearse",
        false,
    );
    assert!(data["error"].as_str().unwrap().contains("--profile"));

    // Invalid PR number is a usage error (64).
    let _ = json(
        &run(&fixture.source, "rehearse", &["--pr", "0", "--json"], 64),
        "rehearse",
        false,
    );

    // Fetch error with synthetic credential in URL fails (1) and redacts the token.
    let synthetic_token = format!("{}{}", "ghp_", "0123456789abcdef0123456789abcdef0123");
    let bad_remote = format!("https://user:{synthetic_token}@127.0.0.1:1/example/repo.git");
    let out = run(
        &fixture.source,
        "rehearse",
        &[
            "--pr",
            "12",
            "--remote",
            &bad_remote,
            "--data-dir",
            data_dir,
            "--json",
        ],
        1,
    );
    let data = json(&out, "rehearse", false);
    let error = data["error"].as_str().unwrap();
    assert!(!error.is_empty());
    assert!(!error.contains(&synthetic_token));
}

#[cfg(target_os = "linux")]
#[test]
fn open_prs_discovers_via_github_connector_and_rehearses_via_mirror() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = RemoteFixture::new();
    // Point `origin` at a GitHub URL so `--open-prs` resolves (github.com, example, repo),
    // while `--remote <fixture.remote>` supplies the local bare Git fixture without network.
    let set_origin = Command::new("git")
        .current_dir(&fixture.source)
        .args([
            "remote",
            "set-url",
            "origin",
            "https://github.com/example/repo.git",
        ])
        .output()
        .unwrap();
    assert!(set_origin.status.success());

    let profile = forge_store::profile::Profile::new(&fixture.data_dir, "work").unwrap();
    let account = forge_core::account::AccountId::new("github", "github.com", "4242").unwrap();
    let mut store = forge_store::SqliteStore::open(profile.database()).unwrap();
    let _cred_ref = store.prepare_account_credential(&account).unwrap();
    store.activate_account(&account).unwrap();
    store.bind_repository("example/repo", &account).unwrap();
    drop(store);

    let bin_dir = fixture.root.join("fake-bin");
    fs::create_dir_all(&bin_dir).unwrap();

    // Mock `secret-tool` returning a synthetic test credential value.
    let keyring_shim = bin_dir.join("secret-tool");
    fs::write(
        &keyring_shim,
        "#!/bin/sh\nif [ \"$1\" = \"lookup\" ]; then printf '%s' 'test-credential-value'; exit 0; fi\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&keyring_shim, fs::Permissions::from_mode(0o700)).unwrap();

    // Mock `gh` responding to `api --hostname github.com user` and `api graphql`.
    let gh_script = bin_dir.join("gh");
    let graphql_payload = serde_json::json!({
        "data": {
            "rateLimit": { "cost": 1, "remaining": 4999, "limit": 5000, "resetAt": "2027-01-01T12:00:00Z" },
            "repository": {
                "pullRequests": {
                    "pageInfo": { "hasNextPage": false, "endCursor": null },
                    "nodes": [
                        {
                            "id": "PR_12",
                            "number": 12,
                            "title": "PR 12",
                            "state": "OPEN",
                            "url": "https://github.com/example/repo/pull/12",
                            "baseRefName": "main",
                            "updatedAt": "2027-01-01T00:00:00Z",
                            "headRefOid": "1111111111111111111111111111111111111111",
                            "commits": { "nodes": [] }
                        },
                        {
                            "id": "PR_13",
                            "number": 13,
                            "title": "PR 13",
                            "state": "OPEN",
                            "url": "https://github.com/example/repo/pull/13",
                            "baseRefName": "main",
                            "updatedAt": "2027-01-01T00:00:00Z",
                            "headRefOid": "2222222222222222222222222222222222222222",
                            "commits": { "nodes": [] }
                        }
                    ]
                }
            }
        }
    });
    fs::write(
        fixture.root.join("graphql.json"),
        graphql_payload.to_string(),
    )
    .unwrap();
    let gh_body = format!(
        "#!/bin/sh\nif [ \"$1\" = \"api\" ] && [ \"$2\" = \"graphql\" ]; then\n  cat \"{}\"\n  exit 0\nfi\nif [ \"$1\" = \"api\" ]; then\n  printf '{{\"id\":4242}}'\n  exit 0\nfi\nexit 0\n",
        fixture.root.join("graphql.json").display()
    );
    fs::write(&gh_script, gh_body).unwrap();
    fs::set_permissions(&gh_script, fs::Permissions::from_mode(0o700)).unwrap();

    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run_open_prs = |extra: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_sup"))
            .arg("rehearse")
            .arg("--repo")
            .arg(&fixture.source)
            .arg("--open-prs")
            .arg("--profile")
            .arg("work")
            .arg("--remote")
            .arg(&fixture.remote)
            .arg("--data-dir")
            .arg(&fixture.data_dir)
            .args(extra)
            .env("PATH", &path_env)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "stdout: {}; stderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };

    let data = json(&run_open_prs(&["--json"]), "rehearse", true);
    assert_eq!(data["status"], "conflicts");
    assert_eq!(data["coverage"]["heads_checked"], 2);
    assert_eq!(data["coverage"]["pairs_checked"], 1);
    assert_eq!(data["missing_prs"], serde_json::json!([]));
    assert_eq!(data["pairs"][0]["clean"], false);
    assert_eq!(
        data["pairs"][0]["conflict_paths"],
        serde_json::json!(["shared.txt"])
    );

    let text = String::from_utf8(run_open_prs(&[]).stdout).unwrap();
    assert!(text.contains("Rehearsal: conflicts."));
    assert!(text.contains("pr#12"));
    assert!(text.contains("pr#13"));
    assert!(text.contains("shared.txt"));
}
