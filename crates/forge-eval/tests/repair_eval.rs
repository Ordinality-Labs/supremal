use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use forge_core::culprit::MAX_REPAIR_CANDIDATES;
use forge_core::trunk::{CheckVerdict, HostGateStatus, NotEvaluatedReason, TrunkHealth};
use forge_eval::{
    EvalPolicy, OpenChange, RepairOutcomeSummary, SandboxBackend, TrunkCheckConfig,
    evaluate_trunk_checks, find_repair_for_check, load_trunk_checks_from_commit,
};
use forge_git::ManagedMirror;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("supremal-eval-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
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
    panic!("python3 or python is required for forge-eval integration tests");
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

/// Initialize a local offline repo with `supremal.toml`, a trusted ratchet
/// checker script in `scripts/check_ratchet.py`, and a tracked file `app.txt`.
/// Returns `(trusted_trunk_oid, broken_trunk_oid)`.
fn init_broken_trunk_repo(dir: &Path) -> (String, String) {
    git_ok(dir, &["init", "-b", "main"]);
    git_ok(dir, &["config", "user.name", "Test"]);
    git_ok(dir, &["config", "user.email", "test@example.invalid"]);

    let py = python_exe();
    fs::create_dir_all(dir.join("scripts")).unwrap();
    fs::write(
        dir.join("supremal.toml"),
        format!(
            r#"[[trunk_check]]
name = "file-size-ratchet"
run = ["{py}", "{{tool}}/scripts/check_ratchet.py", "--max-lines", "3"]
subject = "{{tree}}"
class = "whole-tree"
timeout = "30s"
"#
        ),
    )
    .unwrap();

    fs::write(
        dir.join("scripts/check_ratchet.py"),
        r#"import os, pathlib, sys

assert os.environ.get("GIT_TERMINAL_PROMPT") == "0", "expected hardened git env"
for forbidden in ("GH_TOKEN", "GITHUB_TOKEN", "GIT_ASKPASS", "SSH_ASKPASS"):
    assert forbidden not in os.environ, f"credential var leaked: {forbidden}"

max_lines = int(sys.argv[2])
tree = pathlib.Path(sys.argv[3])
assert not (tree / ".git").exists(), "exported tree must not contain .git"

target = tree / "app.txt"
# Verify {tree} files are read-only
try:
    with open(target, "a") as fh:
        fh.write("x")
    print("ERROR: exported tree file was writable", file=sys.stderr)
    sys.exit(2)
except PermissionError:
    pass

lines = len(target.read_text().splitlines())
if lines > max_lines:
    print(f"ERROR: app.txt: {lines} lines exceeds allowlist cap {max_lines}", file=sys.stderr)
    sys.exit(1)
"#,
    )
    .unwrap();

    fs::write(dir.join("app.txt"), "line1\nline2\n").unwrap();
    git_ok(dir, &["add", "."]);
    git_ok(dir, &["commit", "-m", "trusted passing trunk"]);
    let trusted_trunk = git_ok(dir, &["rev-parse", "HEAD"]);

    // Land a commit on main that breaks the ratchet (5 lines > cap 3).
    fs::write(dir.join("app.txt"), "1\n2\n3\n4\n5\n").unwrap();
    git_ok(dir, &["add", "app.txt"]);
    git_ok(dir, &["commit", "-m", "break trunk ratchet"]);
    let broken_trunk = git_ok(dir, &["rev-parse", "HEAD"]);

    (trusted_trunk, broken_trunk)
}

#[test]
fn finds_repairing_candidate_and_ignores_still_failing_or_unrelated_changes() {
    let root = temp_dir("find-repair");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let (trusted_trunk, broken_trunk) = init_broken_trunk_repo(&source);

    // Candidate 1 (PR 5090, older): touches app.txt but still has 4 lines (fails).
    git_ok(&source, &["checkout", "-b", "pr-5090", &broken_trunk]);
    fs::write(source.join("app.txt"), "1\n2\n3\n4\n").unwrap();
    git_ok(&source, &["add", "app.txt"]);
    git_ok(&source, &["commit", "-m", "partial fix"]);
    let rev_fail = git_ok(&source, &["rev-parse", "HEAD"]);

    // Candidate 2 (PR 5092, newer): touches app.txt and brings it to 2 lines (passes).
    git_ok(&source, &["checkout", "-b", "pr-5092", &broken_trunk]);
    fs::write(source.join("app.txt"), "1\n2\n").unwrap();
    git_ok(&source, &["add", "app.txt"]);
    git_ok(&source, &["commit", "-m", "real repair"]);
    let rev_fix = git_ok(&source, &["rev-parse", "HEAD"]);

    // Candidate 3 (PR 9999, newest): does not touch failing file app.txt.
    git_ok(&source, &["checkout", "-b", "pr-9999", &broken_trunk]);
    fs::write(source.join("notes.txt"), "unrelated\n").unwrap();
    git_ok(&source, &["add", "notes.txt"]);
    git_ok(&source, &["commit", "-m", "unrelated"]);
    let rev_unrelated = git_ok(&source, &["rev-parse", "HEAD"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "eval-repo", &source).unwrap();
    let checks = load_trunk_checks_from_commit(&mirror, &trusted_trunk, None).unwrap();
    assert_eq!(checks.len(), 1);
    let check = &checks[0];

    let policy = EvalPolicy::default();

    // Evaluate trunk tip: must be Broken.
    let trunk_report = evaluate_trunk_checks(
        &mirror,
        &trusted_trunk,
        &broken_trunk,
        &checks,
        HostGateStatus::Green,
        &policy,
    )
    .unwrap();
    assert_eq!(trunk_report.status.health, TrunkHealth::Broken);
    assert_eq!(trunk_report.checks[0].decision.verdict, CheckVerdict::Fail);

    // Search with only the failing candidate -> NoneFound { tested: 1 }.
    let none = find_repair_for_check(
        &mirror,
        &trusted_trunk,
        &broken_trunk,
        check,
        &[String::from("app.txt")],
        &[
            OpenChange {
                pr_number: 5090,
                revision: rev_fail.clone(),
                updated_at_secs: 100,
                touched_paths: Vec::new(),
            },
            OpenChange {
                pr_number: 9999,
                revision: rev_unrelated.clone(),
                updated_at_secs: 300,
                touched_paths: Vec::new(),
            },
        ],
        &policy,
    )
    .unwrap();
    assert_eq!(none.outcome, RepairOutcomeSummary::NoneFound { tested: 1 });

    // Search with all three (supplied unsorted; orchestrator must sort newest-first).
    let found = find_repair_for_check(
        &mirror,
        &trusted_trunk,
        &broken_trunk,
        check,
        &[String::from("app.txt")],
        &[
            OpenChange {
                pr_number: 5090,
                revision: rev_fail,
                updated_at_secs: 100,
                touched_paths: Vec::new(),
            },
            OpenChange {
                pr_number: 5092,
                revision: rev_fix.clone(),
                updated_at_secs: 200,
                touched_paths: Vec::new(),
            },
            OpenChange {
                pr_number: 9999,
                revision: rev_unrelated,
                updated_at_secs: 300,
                touched_paths: Vec::new(),
            },
        ],
        &policy,
    )
    .unwrap();
    assert_eq!(
        found.outcome,
        RepairOutcomeSummary::Found {
            pr_number: 5092,
            revision: rev_fix,
        }
    );
    // Unrelated PR 9999 was skipped; PR 5092 was tested first (newest touching app.txt) and passed.
    assert_eq!(found.evaluations.len(), 1);
    assert_eq!(found.evaluations[0].pr_number, 5092);
    assert_eq!(found.evaluations[0].decision.verdict, CheckVerdict::Pass);

    // Deterministic cleanup: worktrees and scratch directories are empty.
    assert!(
        fs::read_dir(mirror.worktrees_dir())
            .unwrap()
            .next()
            .is_none()
    );
    assert!(fs::read_dir(mirror.scratch_dir()).unwrap().next().is_none());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn caps_evaluation_at_20_newest_first_candidates() {
    let root = temp_dir("cap-20");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let (trusted_trunk, broken_trunk) = init_broken_trunk_repo(&source);

    let mut changes = Vec::new();
    // Create 25 open changes touching app.txt: the oldest one (ts=1) actually fixes
    // app.txt, while the 24 newer ones (ts=2..=25) still fail. Because the cap is
    // 20 newest-first, only ts=25..=6 are tested and the oldest one is not reached.
    git_ok(&source, &["checkout", "-b", "pr-oldest-fix", &broken_trunk]);
    fs::write(source.join("app.txt"), "1\n").unwrap();
    git_ok(&source, &["add", "app.txt"]);
    git_ok(&source, &["commit", "-m", "oldest fix"]);
    let oldest_fix = git_ok(&source, &["rev-parse", "HEAD"]);
    changes.push(OpenChange {
        pr_number: 1,
        revision: oldest_fix,
        updated_at_secs: 1,
        touched_paths: vec![String::from("app.txt")],
    });

    // Create one failing revision reused across 24 newer PRs to keep test fast.
    git_ok(&source, &["checkout", "-b", "pr-failing", &broken_trunk]);
    fs::write(source.join("app.txt"), "1\n2\n3\n4\n").unwrap();
    git_ok(&source, &["add", "app.txt"]);
    git_ok(&source, &["commit", "-m", "still failing"]);
    let failing_rev = git_ok(&source, &["rev-parse", "HEAD"]);

    for n in 2..=25_u64 {
        changes.push(OpenChange {
            pr_number: n,
            revision: failing_rev.clone(),
            updated_at_secs: n,
            touched_paths: vec![String::from("app.txt")],
        });
    }

    let mirror = ManagedMirror::ensure_from_local(&data, "cap-repo", &source).unwrap();
    let checks = load_trunk_checks_from_commit(&mirror, &trusted_trunk, None).unwrap();
    let report = find_repair_for_check(
        &mirror,
        &trusted_trunk,
        &broken_trunk,
        &checks[0],
        &[String::from("app.txt")],
        &changes,
        &EvalPolicy::default(),
    )
    .unwrap();

    assert_eq!(
        report.outcome,
        RepairOutcomeSummary::NoneFound {
            tested: MAX_REPAIR_CANDIDATES
        }
    );
    assert_eq!(report.evaluations.len(), MAX_REPAIR_CANDIDATES);
    assert_eq!(report.evaluations[0].pr_number, 25);
    assert_eq!(report.evaluations[MAX_REPAIR_CANDIDATES - 1].pr_number, 6);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn modified_checker_and_non_separable_check_return_not_evaluated_without_sandbox() {
    let root = temp_dir("checker-mod");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let (trusted_trunk, broken_trunk) = init_broken_trunk_repo(&source);

    // Candidate edits both app.txt AND the checker script to try to spoof a pass.
    git_ok(&source, &["checkout", "-b", "pr-spoof", &broken_trunk]);
    fs::write(source.join("app.txt"), "1\n2\n3\n4\n5\n6\n").unwrap();
    fs::write(
        source.join("scripts/check_ratchet.py"),
        "import sys; sys.exit(0)\n",
    )
    .unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "spoof checker"]);
    let spoof_rev = git_ok(&source, &["rev-parse", "HEAD"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "spoof-repo", &source).unwrap();
    let checks = load_trunk_checks_from_commit(&mirror, &trusted_trunk, None).unwrap();

    let report = find_repair_for_check(
        &mirror,
        &trusted_trunk,
        &broken_trunk,
        &checks[0],
        &[String::from("app.txt")],
        &[OpenChange {
            pr_number: 6001,
            revision: spoof_rev.clone(),
            updated_at_secs: 500,
            touched_paths: Vec::new(),
        }],
        &EvalPolicy {
            sandbox: SandboxBackend::None,
            ..EvalPolicy::default()
        },
    )
    .unwrap();
    assert_eq!(
        report.outcome,
        RepairOutcomeSummary::NoneFound { tested: 1 }
    );
    assert_eq!(
        report.evaluations[0].decision.verdict,
        CheckVerdict::NotEvaluated
    );
    assert_eq!(
        report.evaluations[0].decision.reason,
        Some(NotEvaluatedReason::CheckerModifiedByChange)
    );

    // Non-separable check (does not separate {tool} from {tree}) without sandbox.
    let non_separable = TrunkCheckConfig {
        name: String::from("in-tree-check"),
        run: vec![
            String::from(python_exe()),
            String::from("-c"),
            String::from("pass"),
        ],
        subject: String::new(),
        class: forge_core::check_class::CheckClass::WholeTree,
        timeout: Duration::from_secs(10),
        checker_paths: Vec::new(),
        memory_limit_bytes: None,
    };
    let report_ns = find_repair_for_check(
        &mirror,
        &trusted_trunk,
        &broken_trunk,
        &non_separable,
        &[String::from("app.txt")],
        &[OpenChange {
            pr_number: 6002,
            revision: spoof_rev,
            updated_at_secs: 500,
            touched_paths: vec![String::from("app.txt")],
        }],
        &EvalPolicy {
            sandbox: SandboxBackend::None,
            ..EvalPolicy::default()
        },
    )
    .unwrap();
    assert_eq!(
        report_ns.outcome,
        RepairOutcomeSummary::NoneFound { tested: 1 }
    );
    assert_eq!(
        report_ns.evaluations[0].decision.verdict,
        CheckVerdict::NotEvaluated
    );
    assert!(report_ns.evaluations[0].decision.reason.is_some());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn timeout_memory_limit_and_network_block_map_to_not_evaluated() {
    let root = temp_dir("limits");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();
    let (trusted_trunk, broken_trunk) = init_broken_trunk_repo(&source);

    // Add three helper scripts to trusted trunk for timeout, memory, and network tests.
    git_ok(&source, &["checkout", &trusted_trunk]);
    git_ok(&source, &["checkout", "-b", "trusted-limits"]);
    fs::write(
        source.join("scripts/timeout_check.py"),
        "import time\ntime.sleep(10)\n",
    )
    .unwrap();
    fs::write(
        source.join("scripts/memory_check.py"),
        "import sys\ntry:\n    buf = bytearray(256 * 1024 * 1024)\n    raise MemoryError('forced')\nexcept MemoryError:\n    print('MemoryError: limit exceeded', file=sys.stderr)\n    sys.exit(1)\n",
    )
    .unwrap();
    fs::write(
        source.join("scripts/network_check.py"),
        "import socket, sys\ntry:\n    s = socket.create_connection(('192.0.2.1', 80), 0.2)\n    s.close()\nexcept OSError as e:\n    print(f'network access blocked: {e}', file=sys.stderr)\n    sys.exit(1)\n",
    )
    .unwrap();
    git_ok(&source, &["add", "scripts/"]);
    git_ok(&source, &["commit", "-m", "add limit scripts"]);
    let trusted_limits = git_ok(&source, &["rev-parse", "HEAD"]);

    // Candidate touching app.txt
    git_ok(&source, &["checkout", "-b", "pr-cand", &broken_trunk]);
    fs::write(source.join("app.txt"), "1\n").unwrap();
    git_ok(&source, &["add", "app.txt"]);
    git_ok(&source, &["commit", "-m", "fix app"]);
    let cand_rev = git_ok(&source, &["rev-parse", "HEAD"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "limits-repo", &source).unwrap();
    let py = python_exe();
    let candidate = vec![OpenChange {
        pr_number: 7001,
        revision: cand_rev,
        updated_at_secs: 100,
        touched_paths: vec![String::from("app.txt")],
    }];

    // 1. Timeout -> NotEvaluated (TimedOut)
    let timeout_check = TrunkCheckConfig {
        name: String::from("timeout-check"),
        run: vec![
            String::from(py),
            String::from("{tool}/scripts/timeout_check.py"),
        ],
        subject: String::from("{tree}"),
        class: forge_core::check_class::CheckClass::WholeTree,
        timeout: Duration::from_millis(150),
        checker_paths: Vec::new(),
        memory_limit_bytes: None,
    };
    let r_timeout = find_repair_for_check(
        &mirror,
        &trusted_limits,
        &broken_trunk,
        &timeout_check,
        &[String::from("app.txt")],
        &candidate,
        &EvalPolicy::default(),
    )
    .unwrap();
    assert_eq!(
        r_timeout.outcome,
        RepairOutcomeSummary::NoneFound { tested: 1 }
    );
    assert_eq!(
        r_timeout.evaluations[0].decision.verdict,
        CheckVerdict::NotEvaluated
    );
    assert_eq!(
        r_timeout.evaluations[0].decision.reason,
        Some(NotEvaluatedReason::TimedOut)
    );

    // 2. Memory limit -> NotEvaluated (MemoryLimit)
    let mem_check = TrunkCheckConfig {
        name: String::from("memory-check"),
        run: vec![
            String::from(py),
            String::from("{tool}/scripts/memory_check.py"),
        ],
        subject: String::from("{tree}"),
        class: forge_core::check_class::CheckClass::WholeTree,
        timeout: Duration::from_secs(10),
        checker_paths: Vec::new(),
        memory_limit_bytes: Some(64 * 1024 * 1024),
    };
    let r_mem = find_repair_for_check(
        &mirror,
        &trusted_limits,
        &broken_trunk,
        &mem_check,
        &[String::from("app.txt")],
        &candidate,
        &EvalPolicy::default(),
    )
    .unwrap();
    assert_eq!(r_mem.outcome, RepairOutcomeSummary::NoneFound { tested: 1 });
    assert_eq!(
        r_mem.evaluations[0].decision.verdict,
        CheckVerdict::NotEvaluated
    );
    assert_eq!(
        r_mem.evaluations[0].decision.reason,
        Some(NotEvaluatedReason::MemoryLimit)
    );

    // 3. Network block -> NotEvaluated (NetworkBlocked)
    let net_check = TrunkCheckConfig {
        name: String::from("network-check"),
        run: vec![
            String::from(py),
            String::from("{tool}/scripts/network_check.py"),
        ],
        subject: String::from("{tree}"),
        class: forge_core::check_class::CheckClass::WholeTree,
        timeout: Duration::from_secs(10),
        checker_paths: Vec::new(),
        memory_limit_bytes: None,
    };
    let r_net = find_repair_for_check(
        &mirror,
        &trusted_limits,
        &broken_trunk,
        &net_check,
        &[String::from("app.txt")],
        &candidate,
        &EvalPolicy::default(),
    )
    .unwrap();
    assert_eq!(r_net.outcome, RepairOutcomeSummary::NoneFound { tested: 1 });
    assert_eq!(
        r_net.evaluations[0].decision.verdict,
        CheckVerdict::NotEvaluated
    );
    assert_eq!(
        r_net.evaluations[0].decision.reason,
        Some(NotEvaluatedReason::NetworkBlocked)
    );

    let _ = fs::remove_dir_all(&root);
}
