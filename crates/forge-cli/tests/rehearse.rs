use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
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

fn run_with_mock_ord(repo: &Repo, scenario: &str, args: &[&str], exit_code: i32) -> Output {
    let python = ["python3", "python"]
        .into_iter()
        .find(|program| {
            Command::new(program)
                .arg("--version")
                .output()
                .is_ok_and(|out| out.status.success())
        })
        .expect("python3 or python is required for Ordinality rehearsal tests");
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

fn python_bin() -> &'static str {
    ["python3", "python"]
        .into_iter()
        .find(|program| {
            Command::new(program)
                .arg("--version")
                .output()
                .is_ok_and(|out| out.status.success())
        })
        .expect("python3 or python is required for batch CLI tests")
}

fn setup_batch_ratchet_repo() -> Repo {
    let repo = Repo::new();
    fs::create_dir_all(repo.0.join("scripts")).unwrap();
    fs::write(
        repo.0.join("scripts/check_ratchet.py"),
        r#"import pathlib, sys
tree = pathlib.Path(sys.argv[1])
limit = int((tree / "baseline.txt").read_text().strip())
total = 0
for name in ("a.txt", "b.txt"):
    p = tree / name
    if p.exists():
        total += len(p.read_text().splitlines())
if total > limit:
    print(f"ratchet exceeded: {total} > {limit}", file=sys.stderr)
    sys.exit(1)
"#,
    )
    .unwrap();
    fs::write(
        repo.0.join(".supremal.toml"),
        format!(
            r#"[[trunk_check]]
name = "file-size-ratchet"
run = ["{}", "{{tool}}/scripts/check_ratchet.py"]
subject = "{{tree}}"
class = "whole-tree"
timeout = "15s"
checker_paths = ["scripts/check_ratchet.py"]
"#,
            python_bin()
        ),
    )
    .unwrap();
    fs::write(repo.0.join("baseline.txt"), "4\n").unwrap();
    fs::write(repo.0.join("a.txt"), "a1\n").unwrap();
    fs::write(repo.0.join("b.txt"), "b1\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "configure trunk check"]);
    repo
}

#[test]
fn batch_rehearsal_cli_runs_trunk_checks_persists_state_and_reports_first_breakage() {
    let repo = setup_batch_ratchet_repo();

    // pr-101 passes alone (a.txt = 3 lines, b.txt = 1 line -> 4 <= 4).
    repo.git(&["checkout", "-b", "pr-101", "main"]);
    fs::write(repo.0.join("a.txt"), "a1\na2\na3\n").unwrap();
    repo.git(&["add", "a.txt"]);
    repo.git(&["commit", "-m", "pr 101"]);

    // pr-102 passes alone (a.txt = 1 line, b.txt = 3 lines -> 4 <= 4),
    // and also tries to tamper with .supremal.toml (must be ignored because config comes only from trusted trunk).
    repo.git(&["checkout", "-b", "pr-102", "main"]);
    fs::write(repo.0.join("b.txt"), "b1\nb2\nb3\n").unwrap();
    fs::write(repo.0.join(".supremal.toml"), "").unwrap();
    repo.git(&["add", "b.txt", ".supremal.toml"]);
    repo.git(&["commit", "-m", "pr 102"]);
    repo.git(&["checkout", "main"]);

    let db = repo.0.join("batch.db");
    let db_str = db.to_str().unwrap();

    // Single passing head returns exit 0, ok: true, first_breakage: null.
    let pass_out = repo.run(
        "rehearse",
        &["--batch", "--head", "pr-101", "--db", db_str, "--json"],
        0,
    );
    let pass_data = json(&pass_out, "rehearse", true);
    assert_eq!(pass_data["status"], "clean_text_merge");
    assert_eq!(pass_data["batch"]["complete"], true);
    assert_eq!(pass_data["batch"]["covered_members"], 1);
    assert_eq!(pass_data["batch"]["total_members"], 1);
    assert!(pass_data["batch"]["first_breakage"].is_null());
    assert_eq!(
        pass_data["batch"]["steps"][0]["status"],
        "clean_text_merge_and_checks_passed"
    );

    // Combined [pr-101, pr-102] fails file-size-ratchet (6 > 4) on step 1 and records contradiction.
    let fail_out = repo.run(
        "rehearse",
        &[
            "--batch", "--head", "pr-101", "--head", "pr-102", "--db", db_str, "--json",
        ],
        1,
    );
    let fail_data = json(&fail_out, "rehearse", false);
    assert_eq!(fail_data["status"], "check_failed");
    assert_eq!(fail_data["batch"]["complete"], true);
    assert_eq!(fail_data["batch"]["covered_members"], 2);
    assert_eq!(fail_data["batch"]["total_members"], 2);
    assert_eq!(fail_data["batch"]["first_breakage"]["position"], 1);
    assert_eq!(fail_data["batch"]["first_breakage"]["change_id"], 102);
    assert_eq!(fail_data["batch"]["first_breakage"]["head"], "pr-102");
    assert_eq!(
        fail_data["batch"]["first_breakage"]["kind"]["type"],
        "check_failed"
    );
    assert_eq!(
        fail_data["batch"]["first_breakage"]["kind"]["check"],
        "file-size-ratchet"
    );
    assert!(
        fail_data["batch"]["first_breakage"]["kind"]["diagnostic"]
            .as_str()
            .unwrap()
            .contains("ratchet exceeded: 6 > 4")
    );

    // Human-readable output includes batch summary and first breakage.
    let text = String::from_utf8(
        repo.run(
            "rehearse",
            &["--batch", "--head", "pr-101", "--head", "pr-102"],
            1,
        )
        .stdout,
    )
    .unwrap();
    assert!(text.contains("Batch rehearsal: covered 2/2 members (complete: true)."));
    assert!(text.contains("First breakage: step 1 (pr-102) check 'file-size-ratchet' failed"));

    // Verify SQLite persisted both the batch rehearsals and the contradiction evidence.
    let store = forge_store::SqliteStore::open_readonly(&db).unwrap();
    let reports = store.list_batch_rehearsals(10).unwrap();
    assert_eq!(reports.len(), 2);
    assert!(reports[0].report.is_flagged());
    let cls = store
        .get_check_classification("file-size-ratchet")
        .unwrap()
        .expect("contradiction must be persisted");
    assert_eq!(cls.class, forge_core::check_class::CheckClass::WholeTree);
    assert_eq!(cls.evidence.len(), 1);
    assert_eq!(cls.evidence[0].change_a, 101);
    assert_eq!(cls.evidence[0].change_b, 102);
}

#[test]
fn batch_rehearsal_marks_checker_edits_and_tree_exec_incomplete() {
    let repo = setup_batch_ratchet_repo();
    repo.git(&["checkout", "-b", "edits-checker", "main"]);
    fs::write(
        repo.0.join("scripts/check_ratchet.py"),
        "import sys\nsys.exit(0)\n",
    )
    .unwrap();
    repo.git(&["add", "scripts/check_ratchet.py"]);
    repo.git(&["commit", "-m", "edit checker"]);
    repo.git(&["checkout", "main"]);

    let out = repo.run(
        "rehearse",
        &["--batch", "--head", "edits-checker", "--json"],
        2,
    );
    let data = json(&out, "rehearse", false);
    assert_eq!(data["status"], "incomplete");
    assert_eq!(data["batch"]["complete"], false);
    assert_eq!(
        data["batch"]["steps"][0]["checks"][0]["verdict"],
        "not_evaluated"
    );
    assert_eq!(
        data["batch"]["steps"][0]["checks"][0]["reason"],
        "checker_modified_by_change"
    );

    // Also test a config that executes code from {tree} without a sandbox.
    let unsafe_repo = Repo::new();
    fs::create_dir_all(unsafe_repo.0.join("scripts")).unwrap();
    fs::write(
        unsafe_repo.0.join(".supremal.toml"),
        "[[trunk_check]]\nname = \"tree-exec\"\nrun = [\"{tree}/scripts/run.sh\"]\nclass = \"whole-tree\"\n",
    )
    .unwrap();
    unsafe_repo.git(&["add", "."]);
    unsafe_repo.git(&["commit", "-m", "unsafe check"]);
    unsafe_repo.branch("change-1", "hello\n");
    unsafe_repo.git(&["checkout", "main"]);

    let out = unsafe_repo.run("rehearse", &["--batch", "--head", "change-1", "--json"], 2);
    let data = json(&out, "rehearse", false);
    assert_eq!(data["status"], "incomplete");
    assert_eq!(data["batch"]["complete"], false);
    assert_eq!(
        data["batch"]["steps"][0]["checks"][0]["verdict"],
        "not_evaluated"
    );
    assert_eq!(
        data["batch"]["steps"][0]["checks"][0]["reason"],
        "sandbox_unavailable"
    );
}

#[test]
fn refresh_executes_configured_trunk_checks_and_blocks_on_failure() {
    let repo = Repo::new();
    fs::create_dir_all(repo.0.join("scripts")).unwrap();
    fs::write(
        repo.0.join("scripts/check_derived.py"),
        "import sys\nsys.exit(0)\n",
    )
    .unwrap();
    fs::write(
        repo.0.join("scripts/check_trunk.py"),
        r#"import pathlib, sys
tree = pathlib.Path(sys.argv[1])
if (tree / "forbidden.txt").exists():
    print("forbidden file present", file=sys.stderr)
    sys.exit(1)
"#,
    )
    .unwrap();
    fs::write(
        repo.0.join(".supremal.json"),
        format!(
            r#"{{"derived_files":[{{"path":"counts.json","rule":"add_differences","check":["{}","{{tool}}/scripts/check_derived.py","{{tree}}"]}}]}}"#,
            python_bin()
        ),
    )
    .unwrap();
    fs::write(
        repo.0.join(".supremal.toml"),
        format!(
            r#"[[trunk_check]]
name = "forbid-file"
run = ["{}", "{{tool}}/scripts/check_trunk.py"]
subject = "{{tree}}"
class = "whole-tree"
timeout = "15s"
"#,
            python_bin()
        ),
    )
    .unwrap();
    fs::write(repo.0.join("counts.json"), "{\"a\": 1}\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "base with derived rule and trunk check"]);

    // Branch updates counts.json AND introduces forbidden.txt.
    repo.git(&["checkout", "-b", "breaking-refresh", "main"]);
    fs::write(repo.0.join("counts.json"), "{\"a\": 2}\n").unwrap();
    fs::write(repo.0.join("forbidden.txt"), "nope\n").unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "branch change"]);

    // Trunk also updates counts.json so refresh is needed (derived conflict).
    repo.git(&["checkout", "main"]);
    fs::write(repo.0.join("counts.json"), "{\"a\": 3}\n").unwrap();
    repo.git(&["add", "counts.json"]);
    repo.git(&["commit", "-m", "trunk update"]);

    let data_dir = repo.0.join("refresh-data");
    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .arg("refresh")
        .arg(&repo.0)
        .arg(&data_dir)
        .args(["main", "breaking-refresh", "near", "no-incident"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let data = json(&out, "refresh", false);
    assert_eq!(data["status"], "blocked");
    assert_eq!(data["reason"], "rehearsal_did_not_pass");
}
