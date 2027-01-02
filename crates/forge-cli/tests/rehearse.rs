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
    assert!(text.contains("second: Required data is missing or too old to decide safely."));
    assert!(text.contains("first: Required data is missing or too old to decide safely."));
    assert!(text.contains("sibling conflicts: first (path.txt)"));
    assert!(text.contains("sibling conflicts: second (path.txt)"));
    let mut args = queue.to_vec();
    args.push("--json");
    let data = json(&repo.run("next", &args, 0), "next", true);
    assert_eq!(data["next_cursor"], serde_json::Value::Null);
    assert_eq!(data["has_more"], false);
    assert_eq!(data["items"][0]["step"], "unknown");
    assert_eq!(data["items"][0]["reason_code"], "data_missing_or_stale");
    assert_eq!(data["items"][0]["do_not_push"], false);
    assert_eq!(data["items"][0]["conflict_paths"], serde_json::json!([]));
    assert_eq!(data["items"][0]["sibling_conflicts"][0]["change"], "first");
    assert_eq!(
        data["items"][0]["sibling_conflicts"][0]["conflict_paths"],
        serde_json::json!(["path.txt"])
    );
    assert_eq!(data["items"][1]["step"], "unknown");
    assert_eq!(data["items"][1]["reason_code"], "data_missing_or_stale");
    assert_eq!(data["items"][1]["do_not_push"], false);
    assert_eq!(data["items"][1]["conflict_paths"], serde_json::json!([]));
    assert_eq!(data["items"][1]["sibling_conflicts"][0]["change"], "second");
    assert_eq!(
        data["items"][1]["sibling_conflicts"][0]["conflict_paths"],
        serde_json::json!(["path.txt"])
    );
    args.extend(["--limit", "1"]);
    let data = json(&repo.run("next", &args, 2), "next", false);
    assert_eq!(data["shown"], 1);
    assert_eq!(data["has_more"], true);
    assert_eq!(data["next_cursor"], serde_json::Value::Null);
}

#[test]
fn next_clean_branch_returns_unknown_without_db_and_zero_age() {
    let repo = Repo::new();
    repo.branch("clean", "clean\n");
    let data = json(
        &repo.run("next", &["--head", "clean", "--json"], 0),
        "next",
        true,
    );
    assert_eq!(data["total"], 1);
    assert_eq!(data["shown"], 1);
    assert_eq!(data["partial"], false);
    assert_eq!(data["has_more"], false);
    assert_eq!(data["next_cursor"], serde_json::Value::Null);
    let item = &data["items"][0];
    assert_eq!(item["change"], "clean");
    assert_eq!(item["step"], "unknown");
    assert_eq!(item["actor"], "none");
    assert_eq!(item["reason_code"], "data_missing_or_stale");
    assert_eq!(item["do_not_push"], false);
    assert_eq!(item["evidence_age_ms"], 0);
    assert_eq!(item["conflict_paths"], serde_json::json!([]));
    assert_eq!(item["sibling_conflicts"], serde_json::json!([]));
}

#[test]
fn next_trunk_conflict_returns_repair_with_conflict_paths() {
    let repo = Repo::new();
    repo.branch("conflicting", "branch\n");
    repo.git(&["switch", "main"]);
    fs::write(repo.0.join("path.txt"), "trunk\n").unwrap();
    repo.git(&["add", "path.txt"]);
    repo.git(&["commit", "-m", "trunk"]);

    let text = String::from_utf8(repo.run("next", &["--head", "conflicting"], 0).stdout).unwrap();
    assert!(text.contains("conflicting: Change conflicts with the trunk."));
    assert!(text.contains("trunk conflicts: path.txt"));

    let data = json(
        &repo.run("next", &["--head", "conflicting", "--json"], 0),
        "next",
        true,
    );
    let item = &data["items"][0];
    assert_eq!(item["step"], "repair");
    assert_eq!(item["actor"], "agent");
    assert_eq!(item["reason_code"], "conflicts_with_trunk");
    assert_eq!(item["do_not_push"], false);
    assert_eq!(item["conflict_paths"], serde_json::json!(["path.txt"]));
    assert_eq!(item["evidence"]["kind"], "conflicts_with_trunk");
    assert_eq!(item["evidence"]["paths"], serde_json::json!(["path.txt"]));
    assert_eq!(item["sibling_conflicts"], serde_json::json!([]));
}

#[test]
fn next_sibling_conflicts_are_independent_of_head_order() {
    let repo = Repo::new();
    repo.branch("alpha", "alpha\n");
    repo.branch("beta", "beta\n");

    let ab = json(
        &repo.run("next", &["--head", "alpha", "--head", "beta", "--json"], 0),
        "next",
        true,
    );
    let ba = json(
        &repo.run("next", &["--head", "beta", "--head", "alpha", "--json"], 0),
        "next",
        true,
    );

    let find = |data: &Value, name: &str| {
        data["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["change"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(find(&ab, "alpha"), find(&ba, "alpha"));
    assert_eq!(find(&ab, "beta"), find(&ba, "beta"));
}

#[test]
fn next_reports_cached_evidence_age_and_clamps_future_timestamps() {
    use forge_store::{CachedMerge, RehearsalKey, RehearsalKind, SqliteStore};

    let repo = Repo::new();
    repo.branch("first", "first\n");
    repo.branch("second", "second\n");

    let rev = |name: &str| -> String {
        let out = Command::new("git")
            .current_dir(&repo.0)
            .args(["rev-parse", name])
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let trunk_oid = rev("main");
    let first_oid = rev("first");
    let second_oid = rev("second");

    let db = repo.0.join("cache-age.db");
    let db_str = db.to_str().unwrap();

    // Populate the SQLite rehearsal cache.
    repo.run(
        "next",
        &[
            "--head", "first", "--head", "second", "--db", db_str, "--json",
        ],
        0,
    );

    // Backdate the trunk entry for `first` by 5 seconds and check that `evidence_age_ms` reflects it.
    {
        let mut store = SqliteStore::open(&db).unwrap();
        let trunk_key = RehearsalKey {
            kind: RehearsalKind::Trunk,
            left_commit: &trunk_oid,
            right_commit: &first_oid,
            attributes: "",
        };
        let existing = store.get_rehearsal(trunk_key).unwrap().unwrap();
        let backdated = CachedMerge {
            computed_at_ms: existing.computed_at_ms - 5_000,
            ..existing
        };
        store
            .put_rehearsal_batch([(trunk_key, &backdated)])
            .unwrap();
    }

    let data = json(
        &repo.run(
            "next",
            &[
                "--head", "first", "--head", "second", "--db", db_str, "--json",
            ],
            0,
        ),
        "next",
        true,
    );
    let first_age = data["items"][0]["evidence_age_ms"].as_u64().unwrap();
    assert!(
        first_age >= 4_500,
        "expected backdated cache age >= 4500ms, got {first_age}"
    );

    // Move all cache timestamps for `second` into the future to verify clock skew clamps to 0.
    {
        let mut store = SqliteStore::open(&db).unwrap();
        let trunk_key = RehearsalKey {
            kind: RehearsalKind::Trunk,
            left_commit: &trunk_oid,
            right_commit: &second_oid,
            attributes: "",
        };
        let pair_key = RehearsalKey {
            kind: RehearsalKind::Pair,
            left_commit: &first_oid,
            right_commit: &second_oid,
            attributes: "",
        };
        let future_trunk = {
            let existing = store.get_rehearsal(trunk_key).unwrap().unwrap();
            CachedMerge {
                computed_at_ms: existing.computed_at_ms + 60_000,
                ..existing
            }
        };
        let future_pair = {
            let existing = store.get_rehearsal(pair_key).unwrap().unwrap();
            CachedMerge {
                computed_at_ms: existing.computed_at_ms + 60_000,
                ..existing
            }
        };
        store
            .put_rehearsal_batch([(trunk_key, &future_trunk), (pair_key, &future_pair)])
            .unwrap();
    }

    let data = json(
        &repo.run(
            "next",
            &[
                "--head", "first", "--head", "second", "--db", db_str, "--json",
            ],
            0,
        ),
        "next",
        true,
    );
    assert_eq!(data["items"][1]["evidence_age_ms"], 0);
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
fn live_rehearse_json_pipes_into_suggest_order_and_rehearse_stdin() {
    use std::io::Write;
    use std::process::Stdio;

    let repo = Repo::new();
    // Create a branch that will conflict with trunk once main advances.
    repo.branch("stale", "stale-branch\n");
    repo.git(&["switch", "main"]);
    fs::write(repo.0.join("path.txt"), "trunk-line\n").unwrap();
    repo.git(&["add", "path.txt"]);
    repo.git(&["commit", "-m", "advance main"]);

    // Two branches that pass trunk check cleanly but conflict with each other.
    repo.git(&["checkout", "-b", "first", "main"]);
    fs::write(repo.0.join("shared.txt"), "first\n").unwrap();
    repo.git(&["add", "shared.txt"]);
    repo.git(&["commit", "-m", "first"]);

    repo.git(&["checkout", "-b", "second", "main"]);
    fs::write(repo.0.join("shared.txt"), "second\n").unwrap();
    repo.git(&["add", "shared.txt"]);
    repo.git(&["commit", "-m", "second"]);

    // An independent branch that conflicts with nothing.
    repo.git(&["checkout", "-b", "indep", "main"]);
    fs::write(repo.0.join("indep.txt"), "indep\n").unwrap();
    repo.git(&["add", "indep.txt"]);
    repo.git(&["commit", "-m", "indep"]);

    let live = repo.run("rehearse", &["--json"], 0);

    let pipe_to = |args: &[&str]| -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&live.stdout).unwrap();
        child.wait_with_output().unwrap()
    };

    // Pipe live JSON into `sup suggest order --input -` (text and JSON).
    let suggest_text = pipe_to(&["suggest", "order", "--input", "-"]);
    assert_eq!(
        suggest_text.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&suggest_text.stderr)
    );
    let text = String::from_utf8(suggest_text.stdout).unwrap();
    assert!(text.contains("Advice only. The queue still decides."));
    assert!(text.contains("Suggested landing order:"));
    assert!(text.contains("Not rehearsed stale:"));
    assert!(text.contains("path.txt"));

    let suggest_json = pipe_to(&["suggest", "order", "--input", "-", "--json"]);
    assert_eq!(suggest_json.status.code(), Some(0));
    let data = json(&suggest_json, "suggest order", true);
    assert_eq!(data["advisory"], true);
    let ordered_ids: Vec<&str> = data["ordered"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(ordered_ids.len(), 3);
    assert!(ordered_ids.contains(&"indep"));
    assert!(ordered_ids.contains(&"first"));
    assert!(ordered_ids.contains(&"second"));
    assert_eq!(data["unrehearsed"].as_array().unwrap().len(), 1);
    assert_eq!(data["unrehearsed"][0]["id"], "stale");
    assert!(
        data["unrehearsed"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("path.txt")
    );

    // Pipe the same live JSON into `sup rehearse --input - --json`.
    let rehearse_json = pipe_to(&["rehearse", "--input", "-", "--json"]);
    assert_eq!(rehearse_json.status.code(), Some(2));
    let data = json(&rehearse_json, "rehearse", false);
    assert_eq!(data["incomplete"], true);
    assert_eq!(data["independent"][0]["id"], "indep");
    assert_eq!(data["unrehearsed"][0]["id"], "stale");
    assert_eq!(data["unrehearsed"][0]["reason_code"], "trunk_conflict");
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
    panic!("python3 or python is required for live trunk check tests");
}

fn init_ratchet_repo_with_config(repo: &Repo) {
    fs::create_dir_all(repo.0.join("scripts")).unwrap();
    fs::write(
        repo.0.join("scripts").join("check_ratchet.py"),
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
    fs::write(repo.0.join("baseline.txt"), "4\n").unwrap();
    fs::write(repo.0.join("a.txt"), "a1\n").unwrap();
    fs::write(repo.0.join("b.txt"), "b1\n").unwrap();
    fs::write(
        repo.0.join(".supremal.json"),
        serde_json::json!({
            "schema_version": 1,
            "trunk_checks": [
                {
                    "name": "file-size-ratchet",
                    "run": [python_exe(), "{tool}/scripts/check_ratchet.py", "{tree}"],
                    "class": "whole-tree",
                    "checker_paths": ["scripts/check_ratchet.py"],
                    "fast": true,
                    "timeout_secs": 15
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-m", "configure trunk check"]);
}

#[test]
fn live_rehearse_checks_reports_failing_whole_tree_check_and_pipes_into_order_advice() {
    use std::io::Write;
    use std::process::Stdio;

    let repo = Repo::new();
    init_ratchet_repo_with_config(&repo);

    // pr-1 adds 2 lines to a.txt (passes alone: 3 <= 4).
    repo.git(&["checkout", "-b", "pr-1", "main"]);
    fs::write(repo.0.join("a.txt"), "a1\na2\na3\n").unwrap();
    repo.git(&["add", "a.txt"]);
    repo.git(&["commit", "-m", "pr-1"]);

    // pr-2 adds 2 lines to b.txt (passes alone: 3 <= 4; together with pr-1: 6 > 4 -> fails).
    repo.git(&["checkout", "-b", "pr-2", "main"]);
    fs::write(repo.0.join("b.txt"), "b1\nb2\nb3\n").unwrap();
    repo.git(&["add", "b.txt"]);
    repo.git(&["commit", "-m", "pr-2"]);

    repo.git(&["checkout", "main"]);

    // Without --checks, live rehearsal stays text-only.
    let text_only = json(&repo.run("rehearse", &["--json"], 0), "rehearse", true);
    assert_eq!(text_only["status"], "clean_text_merge");
    assert!(text_only.get("check_conflicts").is_none());

    // With --checks, live rehearsal runs the trusted trunk check and emits check evidence.
    let live = repo.run("rehearse", &["--checks", "--json"], 0);
    let data = json(&live, "rehearse", true);
    assert_eq!(data["status"], "conflicts");
    assert_eq!(data["incomplete"], false);
    assert_eq!(data["checks"]["enabled"], true);
    assert_eq!(data["checks"]["complete"], true);
    assert_eq!(
        data["pairs"][0]["failed_checks"],
        serde_json::json!(["file-size-ratchet"])
    );
    assert_eq!(
        data["check_conflicts"],
        serde_json::json!([{
            "change_a": "pr-1",
            "change_b": "pr-2",
            "paths": [],
            "whole_tree_check": "file-size-ratchet"
        }])
    );

    let pipe_to = |args: &[&str]| -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&live.stdout).unwrap();
        child.wait_with_output().unwrap()
    };

    // Pipe into `sup suggest order --input - --json`.
    let suggest_out = pipe_to(&["suggest", "order", "--input", "-", "--json"]);
    assert_eq!(suggest_out.status.code(), Some(0));
    let suggest_data = json(&suggest_out, "suggest order", true);
    assert_eq!(suggest_data["ordered"][0]["id"], "pr-1");
    assert_eq!(
        suggest_data["ordered"][0]["avoided_paths"],
        serde_json::json!([])
    );
    assert_eq!(
        suggest_data["ordered"][0]["avoided_checks"],
        serde_json::json!(["file-size-ratchet"])
    );
    assert_eq!(suggest_data["ordered"][1]["id"], "pr-2");
    assert_eq!(
        suggest_data["ordered"][1]["avoided_paths"],
        serde_json::json!([])
    );
    assert_eq!(
        suggest_data["ordered"][1]["avoided_checks"],
        serde_json::json!([])
    );

    // Pipe into `sup rehearse --input - --json`.
    let rehearse_out = pipe_to(&["rehearse", "--input", "-", "--json"]);
    assert_eq!(rehearse_out.status.code(), Some(0));
    let rehearse_data = json(&rehearse_out, "rehearse", true);
    assert_eq!(rehearse_data["ordered"][0]["id"], "pr-1");
    assert_eq!(rehearse_data["ordered"][0]["active_blocks"], 1);
    assert_eq!(
        rehearse_data["ordered"][0]["avoided_checks"],
        serde_json::json!(["file-size-ratchet"])
    );
    assert_eq!(rehearse_data["ordered"][1]["id"], "pr-2");
    assert_eq!(rehearse_data["ordered"][1]["active_blocks"], 0);
    assert_eq!(
        rehearse_data["ordered"][1]["avoided_paths"],
        serde_json::json!([])
    );
    assert_eq!(
        rehearse_data["ordered"][1]["avoided_checks"],
        serde_json::json!([])
    );
}

#[test]
fn live_rehearse_checks_marks_incomplete_when_branch_edits_checker_without_sandbox() {
    let repo = Repo::new();
    init_ratchet_repo_with_config(&repo);

    repo.git(&["checkout", "-b", "pr-clean", "main"]);
    fs::write(repo.0.join("a.txt"), "a1\na2\n").unwrap();
    repo.git(&["add", "a.txt"]);
    repo.git(&["commit", "-m", "clean change"]);

    repo.git(&["checkout", "-b", "pr-edit-checker", "main"]);
    fs::write(
        repo.0.join("scripts").join("check_ratchet.py"),
        "import sys\nsys.exit(0)\n",
    )
    .unwrap();
    repo.git(&["add", "scripts/check_ratchet.py"]);
    repo.git(&["commit", "-m", "attempt to bypass checker"]);

    repo.git(&["checkout", "main"]);

    let out = repo.run("rehearse", &["--checks", "--json"], 2);
    let data = json(&out, "rehearse", false);
    assert_eq!(data["status"], "incomplete");
    assert_eq!(data["incomplete"], true);
    assert_eq!(data["checks"]["complete"], false);
    assert_eq!(data["checks"]["incomplete"], true);
    let uneval = data["checks"]["unevaluated_checks"].as_array().unwrap();
    assert!(!uneval.is_empty());
    assert_eq!(uneval[0]["check"], "file-size-ratchet");
    assert_eq!(uneval[0]["reason"], "checker_modified_by_change");
}

#[test]
fn live_rehearse_checks_marks_incomplete_on_timeout_budget_expiration() {
    let repo = Repo::new();
    fs::create_dir_all(repo.0.join("scripts")).unwrap();
    fs::write(
        repo.0.join("scripts").join("slow_check.py"),
        "import time\ntime.sleep(5)\n",
    )
    .unwrap();
    fs::write(
        repo.0.join(".supremal.json"),
        serde_json::json!({
            "schema_version": 1,
            "trunk_checks": [
                {
                    "name": "slow-whole-tree",
                    "run": [python_exe(), "{tool}/scripts/slow_check.py", "{tree}"],
                    "class": "whole-tree",
                    "checker_paths": ["scripts/slow_check.py"],
                    "fast": true,
                    "timeout_secs": 30
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-m", "configure slow check"]);

    repo.git(&["checkout", "-b", "b1", "main"]);
    fs::write(repo.0.join("f1.txt"), "1\n").unwrap();
    repo.git(&["add", "f1.txt"]);
    repo.git(&["commit", "-m", "b1"]);

    repo.git(&["checkout", "-b", "b2", "main"]);
    fs::write(repo.0.join("f2.txt"), "2\n").unwrap();
    repo.git(&["add", "f2.txt"]);
    repo.git(&["commit", "-m", "b2"]);

    repo.git(&["checkout", "main"]);

    let out = repo.run(
        "rehearse",
        &["--checks", "--timeout-secs", "1", "--json"],
        2,
    );
    let data = json(&out, "rehearse", false);
    assert_eq!(data["status"], "incomplete");
    assert_eq!(data["incomplete"], true);
    assert_eq!(data["checks"]["complete"], false);
    assert_eq!(data["checks"]["hit_time_limit"], true);
}
