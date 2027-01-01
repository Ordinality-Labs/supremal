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

#[test]
fn rehearsal_and_next_classify_derived_conflicts_and_surface_stage_2_source_conflicts() {
    let repo = Repo::new();
    let config = r#"{
        "derived_files": [
            {
                "path": "file_size_ratchet.json",
                "rule": "add_differences",
                "format": "file_size_ratchet",
                "check": ["{tool}/check.py"]
            }
        ]
    }"#;
    fs::write(repo.0.join(".supremal.json"), config).unwrap();
    fs::write(
        repo.0.join("file_size_ratchet.json"),
        "{\"max_lines\":10,\"allowlist\":{\"a\":1}}\n",
    )
    .unwrap();
    fs::write(repo.0.join("src.txt"), "base\n").unwrap();
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-m", "Base with derived config"]);

    repo.git(&["checkout", "-b", "branch-a", "main"]);
    fs::write(
        repo.0.join("file_size_ratchet.json"),
        "{\"max_lines\":10,\"allowlist\":{\"a\":2}}\n",
    )
    .unwrap();
    fs::write(repo.0.join("src.txt"), "branch-a\n").unwrap();
    repo.git(&["commit", "-am", "branch-a"]);

    repo.git(&["checkout", "-b", "branch-b", "main"]);
    fs::write(
        repo.0.join("file_size_ratchet.json"),
        "{\"max_lines\":10,\"allowlist\":{\"a\":3}}\n",
    )
    .unwrap();
    fs::write(repo.0.join("src.txt"), "branch-b\n").unwrap();
    repo.git(&["commit", "-am", "branch-b"]);

    repo.git(&["checkout", "main"]);
    fs::write(
        repo.0.join("file_size_ratchet.json"),
        "{\"max_lines\":10,\"allowlist\":{\"a\":4}}\n",
    )
    .unwrap();
    repo.git(&["commit", "-am", "main ratchet update"]);

    let data = json(
        &repo.run("rehearse", &["--json", "--landing-order"], 0),
        "rehearse",
        true,
    );
    assert_eq!(data["status"], "conflicts");
    assert_eq!(data["coverage"]["heads_total"], 2);
    assert_eq!(data["coverage"]["heads_checked"], 2);
    assert_eq!(data["coverage"]["pairs_total"], 1);
    assert_eq!(data["coverage"]["pairs_checked"], 1);
    for entry in data["trunk"].as_array().unwrap() {
        assert_eq!(entry["clean"], false);
        assert_eq!(entry["status"], "derived_only");
        assert_eq!(entry["source_conflict_paths"], serde_json::json!([]));
        assert_eq!(
            entry["derived_conflicts"],
            serde_json::json!([{
                "path": "file_size_ratchet.json",
                "rule": "add_differences",
            }])
        );
    }
    assert_eq!(data["pairs"][0]["status"], "blocking");
    assert_eq!(
        data["pairs"][0]["source_conflict_paths"],
        serde_json::json!(["src.txt"])
    );
    assert_eq!(
        data["pairs"][0]["derived_conflicts"],
        serde_json::json!([{
            "path": "file_size_ratchet.json",
            "rule": "add_differences",
        }])
    );
    assert_eq!(data["landing_order"]["direct_conflicts"], 1);
    assert_eq!(data["landing_order"]["stopped_on_derived_conflict"], true);

    let text = String::from_utf8(repo.run("rehearse", &["--landing-order"], 0).stdout).unwrap();
    assert!(text.contains("derived-only (file_size_ratchet.json [add_differences])"));
    assert!(text.contains("src.txt; derived: file_size_ratchet.json [add_differences]"));
    assert!(text.contains("Sequential accumulation stopped at a derived-only conflict."));

    let next_data = json(
        &repo.run(
            "next",
            &["--head", "branch-a", "--head", "branch-b", "--json"],
            0,
        ),
        "next",
        true,
    );
    assert_eq!(next_data["items"][0]["reason_code"], "queued_or_running");
    assert_eq!(
        next_data["items"][0]["derived_conflicts"],
        serde_json::json!([{
            "path": "file_size_ratchet.json",
            "rule": "add_differences",
        }])
    );
    assert_eq!(
        next_data["items"][1]["reason_code"],
        "queued_sibling_conflict"
    );
    assert_eq!(
        next_data["items"][1]["evidence"]["paths"],
        serde_json::json!(["src.txt"])
    );
    assert_eq!(
        next_data["items"][1]["derived_conflicts"],
        serde_json::json!([{
            "path": "file_size_ratchet.json",
            "rule": "add_differences",
        }])
    );

    let next_text = String::from_utf8(
        repo.run("next", &["--head", "branch-a", "--head", "branch-b"], 0)
            .stdout,
    )
    .unwrap();
    assert!(next_text.contains("derived-file conflict: file_size_ratchet.json [add_differences]"));
}

#[test]
fn derived_only_rehearsal_is_not_reported_as_clean_text_merge() {
    let repo = Repo::new();
    let config = r#"{
        "derived_files": [
            {
                "path": "generated.json",
                "rule": "regenerate",
                "generate": ["{tool}/gen.py"],
                "check": ["{tool}/check.py"]
            }
        ]
    }"#;
    fs::write(repo.0.join(".supremal.json"), config).unwrap();
    fs::write(repo.0.join("generated.json"), "{\"a\":1}\n").unwrap();
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-m", "Base"]);

    repo.git(&["checkout", "-b", "branch-a", "main"]);
    fs::write(repo.0.join("generated.json"), "{\"a\":2}\n").unwrap();
    repo.git(&["commit", "-am", "branch-a"]);

    repo.git(&["checkout", "main"]);
    fs::write(repo.0.join("generated.json"), "{\"a\":3}\n").unwrap();
    repo.git(&["commit", "-am", "main"]);

    let data = json(&repo.run("rehearse", &["--json"], 0), "rehearse", true);
    assert_eq!(data["status"], "derived_conflicts");
    assert_eq!(data["trunk"][0]["status"], "derived_only");
    assert_eq!(
        data["trunk"][0]["derived_conflicts"],
        serde_json::json!([{"path": "generated.json", "rule": "regenerate"}])
    );

    let text = String::from_utf8(repo.run("rehearse", &[], 0).stdout).unwrap();
    assert!(text.contains("Rehearsal: derived-file conflicts only."));
    assert!(!text.contains("clean text merge"));
    assert!(text.contains("derived-only (generated.json [regenerate])"));

    let next_data = json(
        &repo.run("next", &["--head", "branch-a", "--json"], 0),
        "next",
        true,
    );
    assert_eq!(next_data["items"][0]["reason_code"], "queued_or_running");
    assert_eq!(
        next_data["items"][0]["derived_conflicts"],
        serde_json::json!([{"path": "generated.json", "rule": "regenerate"}])
    );
}

#[test]
fn mixed_source_and_derived_trunk_conflict_stays_blocking_and_excluded_from_stage_2() {
    let repo = Repo::new();
    let config = r#"{
        "derived_files": [
            {
                "path": "file_size_ratchet.json",
                "rule": "add_differences",
                "check": ["{tool}/check.py"]
            }
        ]
    }"#;
    fs::write(repo.0.join(".supremal.json"), config).unwrap();
    fs::write(repo.0.join("file_size_ratchet.json"), "{\"a\":1}\n").unwrap();
    fs::write(repo.0.join("src.txt"), "base\n").unwrap();
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-m", "Base"]);

    repo.git(&["checkout", "-b", "mixed", "main"]);
    fs::write(repo.0.join("file_size_ratchet.json"), "{\"a\":2}\n").unwrap();
    fs::write(repo.0.join("src.txt"), "mixed\n").unwrap();
    repo.git(&["commit", "-am", "mixed"]);

    repo.git(&["checkout", "-b", "clean", "main"]);
    fs::write(repo.0.join("other.txt"), "clean\n").unwrap();
    repo.git(&["add", "other.txt"]);
    repo.git(&["commit", "-m", "clean"]);

    repo.git(&["checkout", "main"]);
    fs::write(repo.0.join("file_size_ratchet.json"), "{\"a\":3}\n").unwrap();
    fs::write(repo.0.join("src.txt"), "main\n").unwrap();
    repo.git(&["commit", "-am", "main"]);

    let data = json(&repo.run("rehearse", &["--json"], 0), "rehearse", true);
    assert_eq!(data["status"], "conflicts");
    assert_eq!(data["coverage"]["pairs_total"], 0);
    let mixed = data["trunk"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["right"] == "mixed")
        .unwrap();
    assert_eq!(mixed["status"], "blocking");
    assert_eq!(
        mixed["source_conflict_paths"],
        serde_json::json!(["src.txt"])
    );
    assert_eq!(
        mixed["derived_conflicts"],
        serde_json::json!([{"path": "file_size_ratchet.json", "rule": "add_differences"}])
    );

    let next_data = json(
        &repo.run("next", &["--head", "mixed", "--json"], 0),
        "next",
        true,
    );
    assert_eq!(next_data["items"][0]["reason_code"], "conflicts_with_trunk");
    assert_eq!(
        next_data["items"][0]["evidence"]["paths"],
        serde_json::json!(["src.txt"])
    );
}

#[test]
fn malformed_supremal_config_on_trunk_fails_rehearsal() {
    let repo = Repo::new();
    fs::write(repo.0.join(".supremal.json"), "{invalid json").unwrap();
    repo.git(&["add", ".supremal.json"]);
    repo.git(&["commit", "-m", "Bad config"]);
    repo.branch("open", "open\n");

    let data = json(&repo.run("rehearse", &["--json"], 1), "rehearse", false);
    assert!(
        data["error"]
            .as_str()
            .unwrap()
            .contains("invalid derived configuration")
    );
}
