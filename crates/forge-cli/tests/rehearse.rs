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
fn sup_preserves_git_report_and_degrades_on_ordinality_errors() {
    let repo = Repo::new();
    repo.branch("first", "first\n");
    for (scenario, expected_reason, expected_hint) in [
        ("unknown", "ordinality.cli.v2", "sup doctor"),
        ("lock-error", "lock_failed", "wait for other ord"),
        (
            "rehearse-invalid-json",
            "invalid Ordinality JSON",
            "sup doctor",
        ),
    ] {
        let degraded = json(
            &run_with_mock_ord(&repo, scenario, &["--json"], 2),
            "rehearse",
            false,
        );
        assert_eq!(degraded["status"], "incomplete", "{scenario}");
        assert_eq!(degraded["coverage"]["complete"], true, "{scenario}");
        assert_eq!(degraded["trunk"][0]["right"], "first", "{scenario}");
        assert_eq!(degraded["trunk"][0]["clean"], true, "{scenario}");
        assert!(
            degraded["ord_rehearsal_incomplete_reason"]
                .as_str()
                .unwrap()
                .contains(expected_reason),
            "{scenario}: {degraded}"
        );
        assert!(
            degraded["ord_rehearsal_hint"]
                .as_str()
                .unwrap()
                .contains(expected_hint),
            "{scenario}: {degraded}"
        );

        let text = String::from_utf8(run_with_mock_ord(&repo, scenario, &[], 2).stdout).unwrap();
        assert!(text.contains("Rehearsal: incomplete"), "{scenario}: {text}");
        assert!(text.contains("Next:"), "{scenario}: {text}");
    }
}

fn run_command_with_mock_ord(
    repo: &Repo,
    command: &str,
    scenario: &str,
    args: &[&str],
    exit_code: i32,
) -> Output {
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
        .args([command, "--repo"])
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
fn single_branch_rehearsal_compares_trunk_verdicts_and_gates_fail_on() {
    let repo = Repo::new();
    repo.branch("first", "first\n");

    // Agreement on trunk verdict.
    let clean = json(
        &run_with_mock_ord(&repo, "colocated", &["--json", "--head", "first"], 0),
        "rehearse",
        true,
    );
    assert_eq!(clean["ord_trunk"][0]["right"], "first");
    assert_eq!(clean["ord_trunk"][0]["outcome"]["status"], "clean");
    assert_eq!(clean["trunk_disagreements"], serde_json::json!([]));

    // Disagreement on trunk verdict: Git clean, Ordinality conflicts-with-base.
    let disagreed = json(
        &run_with_mock_ord(&repo, "trunk-conflict", &["--json", "--head", "first"], 0),
        "rehearse",
        true,
    );
    assert_eq!(disagreed["status"], "conflicts");
    assert_eq!(disagreed["ord_trunk"][0]["outcome"]["status"], "conflict");
    assert_eq!(disagreed["ord_trunk"][0]["outcome"]["paths"][0], "path.txt");
    assert_eq!(
        disagreed["trunk_disagreements"][0]["kind"],
        "git_clean_vcs_conflict"
    );
    let next_cmd = disagreed["trunk_disagreements"][0]["next_command"]
        .as_str()
        .unwrap();
    assert!(next_cmd.contains("ord rehearse pairs --base"));
    assert!(next_cmd.contains("--candidate first"));

    let text = String::from_utf8(
        run_with_mock_ord(&repo, "trunk-conflict", &["--head", "first"], 0).stdout,
    )
    .unwrap();
    assert!(text.contains("Ordinality trunk rehearsal: 1 head(s)."));
    assert!(text.contains("Disagreement, Trunk vs first: Git clean; ord conflict (path.txt)."));
    assert!(text.contains("Next: ord rehearse pairs --base"));

    // --fail-on disagreements and --fail-on conflicts exit 1 when triggered, 0 when clean.
    run_with_mock_ord(
        &repo,
        "trunk-conflict",
        &["--head", "first", "--fail-on", "disagreements"],
        1,
    );
    run_with_mock_ord(
        &repo,
        "trunk-conflict",
        &["--head", "first", "--fail-on", "conflicts"],
        1,
    );
    run_with_mock_ord(
        &repo,
        "colocated",
        &["--head", "first", "--fail-on", "disagreements"],
        0,
    );
    run_with_mock_ord(
        &repo,
        "colocated",
        &["--head", "first", "--fail-on", "conflicts"],
        0,
    );
}

#[test]
fn next_incorporates_ordinality_verdicts_disagreements_and_degraded_warnings() {
    let repo = repo_with_clean_git_pair();

    // Trunk conflict reported by Ordinality turns next step into Repair / conflicts_with_trunk.
    let trunk_conflict = json(
        &run_command_with_mock_ord(
            &repo,
            "next",
            "trunk-conflict",
            &["--head", "first", "--json"],
            0,
        ),
        "next",
        true,
    );
    assert_eq!(trunk_conflict["items"][0]["step"], "repair");
    assert_eq!(
        trunk_conflict["items"][0]["reason_code"],
        "conflicts_with_trunk"
    );
    assert_eq!(
        trunk_conflict["items"][0]["evidence"]["paths"][0],
        "path.txt"
    );
    assert_eq!(trunk_conflict["ordinality"]["status"], "ok");

    // Pair disagreement (Git clean, Ordinality conflict) turns next step into Decide / needs_decision.
    let disagreed = json(
        &run_command_with_mock_ord(
            &repo,
            "next",
            "colocated",
            &["--head", "first", "--head", "second", "--json"],
            0,
        ),
        "next",
        true,
    );
    assert_eq!(disagreed["items"][0]["step"], "decide");
    assert_eq!(disagreed["items"][0]["reason_code"], "needs_decision");
    assert_eq!(
        disagreed["items"][0]["evidence"]["decision_owner"],
        "git_vs_ordinality"
    );
    assert_eq!(disagreed["items"][1]["step"], "decide");
    assert_eq!(
        disagreed["ordinality"]["disagreements"][0]["kind"],
        "git_clean_vcs_conflict"
    );
    assert!(
        disagreed["ordinality"]["disagreements"][0]["next_command"]
            .as_str()
            .unwrap()
            .contains("ord rehearse pairs --base")
    );

    // Degraded Ordinality warns and exits 2 while preserving Git next-step items.
    let degraded = json(
        &run_command_with_mock_ord(
            &repo,
            "next",
            "lock-error",
            &["--head", "first", "--json"],
            2,
        ),
        "next",
        false,
    );
    assert_eq!(degraded["partial"], true);
    assert_eq!(degraded["items"][0]["change"], "first");
    assert_eq!(degraded["ordinality"]["status"], "degraded");
    assert!(
        degraded["ordinality"]["incomplete_reason"]
            .as_str()
            .unwrap()
            .contains("lock_failed")
    );
    assert!(degraded["ordinality"]["hint"].is_string());

    let text = String::from_utf8(
        run_command_with_mock_ord(&repo, "next", "lock-error", &["--head", "first"], 2).stdout,
    )
    .unwrap();
    assert!(text.contains("WARNING: Ordinality rehearsal degraded:"));
    assert!(text.contains("Next:"));
}

#[test]
fn doctor_and_init_report_colocated_ordinality_health_and_remediation() {
    let repo = Repo::new();
    fs::create_dir(repo.0.join(".ord")).unwrap();

    // Healthy colocated repository.
    for cmd in ["doctor", "init"] {
        let out = run_command_with_mock_ord(&repo, cmd, "colocated-dir", &["--json"], 0);
        let data = json(&out, cmd, true);
        assert_eq!(data["ordinality"]["colocated"], true, "{cmd}");
        assert_eq!(data["ordinality"]["schema"], "ordinality.cli.v1", "{cmd}");
        assert_eq!(data["ordinality"]["ok"], true, "{cmd}");
        let text = String::from_utf8(
            run_command_with_mock_ord(&repo, cmd, "colocated-dir", &[], 0).stdout,
        )
        .unwrap();
        assert!(text.contains("ord_colocation: ok"), "{cmd}: {text}");
        assert!(text.contains("ord_binary: ok"), "{cmd}: {text}");
        assert!(text.contains("ord_schema: ok"), "{cmd}: {text}");
    }

    // Schema mismatch in colocated repository fails with actionable next_step.
    for cmd in ["doctor", "init"] {
        let out = run_command_with_mock_ord(&repo, cmd, "colocated-unknown", &["--json"], 1);
        let data = json(&out, cmd, false);
        assert_eq!(data["ordinality"]["ok"], false, "{cmd}");
        let findings = data["ordinality"]["findings"].as_array().unwrap();
        let schema_finding = findings
            .iter()
            .find(|f| f["check"] == "ord_schema")
            .unwrap();
        assert_eq!(schema_finding["status"], "error", "{cmd}");
        assert!(
            schema_finding["next_step"]
                .as_str()
                .unwrap()
                .contains("ordinality.cli.v1"),
            "{cmd}: {schema_finding}"
        );
    }

    // Missing SUP_ORD_BIN containing a synthetic token is redacted in doctor/init output.
    let synthetic_token = format!("{}_{}", "ghp", "1234567890abcdefghijklmnopqrstuv");
    let missing_bin = repo.0.join(&synthetic_token).join("ord");
    for cmd in ["doctor", "init"] {
        let out = Command::new(env!("CARGO_BIN_EXE_sup"))
            .env("SUP_ORD_BIN", &missing_bin)
            .args([cmd, "--repo"])
            .arg(&repo.0)
            .arg("--json")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{cmd}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(!stdout.contains(&synthetic_token), "{cmd}: {stdout}");
        assert!(stdout.contains("[REDACTED]"), "{cmd}: {stdout}");
    }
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
