use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use forge_core::batch_rehearsal::{
    BreakageKind, CandidateCheckSpec, CandidateMergeOutcome, CandidateStatus,
};
use forge_core::check_class::{
    CheckClass, CheckClassification, ClassChangeActor, ClassTransition, PairCheckObservation,
};
use forge_core::trunk::{CheckVerdict, NotEvaluatedReason};
use forge_git::{ManagedMirror, QueuedHead, TrunkCheckCommand};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "supremal-batch-rehearsal-{label}-{}-{id}",
        std::process::id()
    ));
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
    panic!("python3 or python is required to run batch rehearsal tests");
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

fn init_ratchet_repo(dir: &Path) -> String {
    git_ok(dir, &["init", "-b", "main"]);
    git_ok(dir, &["config", "user.name", "Test"]);
    git_ok(dir, &["config", "user.email", "test@example.invalid"]);

    fs::create_dir_all(dir.join("scripts")).unwrap();
    fs::write(
        dir.join("scripts").join("check_ratchet.py"),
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
    fs::write(dir.join("baseline.txt"), "4\n").unwrap();
    fs::write(dir.join("a.txt"), "a1\n").unwrap();
    fs::write(dir.join("b.txt"), "b1\n").unwrap();

    git_ok(dir, &["add", "."]);
    git_ok(dir, &["commit", "-m", "initial trunk with ratchet"]);
    git_ok(dir, &["rev-parse", "HEAD"])
}

fn ratchet_check_cmd(checker_paths: Vec<String>, timeout: Duration) -> TrunkCheckCommand {
    TrunkCheckCommand {
        spec: CandidateCheckSpec {
            name: String::from("file-size-ratchet"),
            class: CheckClass::WholeTree,
            fast: true,
            requires_sandbox: false,
        },
        program: String::from(python_exe()),
        args: vec![
            String::from("{tool}/scripts/check_ratchet.py"),
            String::from("{tree}"),
        ],
        checker_paths,
        timeout,
        sandbox: None,
    }
}

#[test]
fn catches_pass_apart_fail_together_batch_and_learns_whole_tree_class() {
    let root = temp_dir("pass-apart-fail-together");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    let trunk = init_ratchet_repo(&source);

    // PR 101 adds 2 lines to a.txt -> total 3 <= 4 (passes alone).
    git_ok(&source, &["checkout", "-b", "pr-101", &trunk]);
    fs::write(source.join("a.txt"), "a1\na2\na3\n").unwrap();
    git_ok(&source, &["add", "a.txt"]);
    git_ok(&source, &["commit", "-m", "pr 101"]);
    let pr_101 = git_ok(&source, &["rev-parse", "HEAD"]);

    // PR 102 adds 2 lines to b.txt -> total 3 <= 4 (passes alone).
    git_ok(&source, &["checkout", "-b", "pr-102", &trunk]);
    fs::write(source.join("b.txt"), "b1\nb2\nb3\n").unwrap();
    git_ok(&source, &["add", "b.txt"]);
    git_ok(&source, &["commit", "-m", "pr 102"]);
    let pr_102 = git_ok(&source, &["rev-parse", "HEAD"]);

    // Return source to main before mirroring.
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "ratchet", &source).unwrap();
    let checks = vec![ratchet_check_cmd(
        vec![String::from("scripts/check_ratchet.py")],
        Duration::from_secs(15),
    )];

    // Verify each PR passes alone.
    let solo_a = mirror
        .rehearse_next_batch(
            &trunk,
            &[QueuedHead {
                change_id: 101,
                revision: pr_101.clone(),
            }],
            &checks,
        )
        .unwrap();
    assert!(!solo_a.is_flagged());
    assert!(solo_a.complete);
    assert_eq!(solo_a.steps[0].checks[0].verdict, CheckVerdict::Pass);

    let solo_b = mirror
        .rehearse_next_batch(
            &trunk,
            &[QueuedHead {
                change_id: 102,
                revision: pr_102.clone(),
            }],
            &checks,
        )
        .unwrap();
    assert!(!solo_b.is_flagged());
    assert!(solo_b.complete);
    assert_eq!(solo_b.steps[0].checks[0].verdict, CheckVerdict::Pass);

    // Together they produce a clean text merge that breaks file-size-ratchet (5 > 4).
    let combined = mirror
        .rehearse_next_batch(
            &trunk,
            &[
                QueuedHead {
                    change_id: 101,
                    revision: pr_101,
                },
                QueuedHead {
                    change_id: 102,
                    revision: pr_102,
                },
            ],
            &checks,
        )
        .unwrap();

    assert!(combined.is_flagged());
    assert!(combined.complete);
    assert_eq!(combined.steps.len(), 2);
    assert_eq!(
        combined.steps[0].status,
        CandidateStatus::CleanTextMergeAndChecksPassed
    );
    assert_eq!(
        combined.steps[1].status,
        CandidateStatus::CheckFailed {
            failing_checks: vec![String::from("file-size-ratchet")]
        }
    );

    let breakage = combined.first_breakage.as_ref().unwrap();
    assert_eq!(breakage.position, 1);
    assert_eq!(breakage.change_id, 102);
    match &breakage.kind {
        BreakageKind::CheckFailed { check, diagnostic } => {
            assert_eq!(check, "file-size-ratchet");
            assert!(
                diagnostic
                    .as_deref()
                    .is_some_and(|d| d.contains("ratchet exceeded: 6 > 4"))
            );
        }
        other => panic!("expected CheckFailed, got {other:?}"),
    }

    // Feed the observed pair verdicts back into CheckClassification: even if an
    // owner had relaxed it to Composable, this contradicting example demotes it
    // back to WholeTree.
    let mut cls = CheckClassification::new("file-size-ratchet");
    cls.relax(
        CheckClass::Composable,
        ClassChangeActor::Owner,
        "daniel",
        "trial relaxation",
    )
    .unwrap();
    let transition = cls.record_pair_observation(PairCheckObservation {
        change_a: 101,
        change_b: 102,
        batch_id: None,
        a_alone: solo_a.steps[0].checks[0].verdict,
        b_alone: solo_b.steps[0].checks[0].verdict,
        combined: combined.steps[1].checks[0].verdict,
        detail: String::from("a.txt + b.txt passed apart and exceeded baseline together"),
    });
    assert_eq!(transition, ClassTransition::DemotedToWholeTree);
    assert_eq!(cls.class, CheckClass::WholeTree);
    assert_eq!(cls.evidence.len(), 1);

    // Scratch directory must be cleaned up.
    assert_eq!(fs::read_dir(mirror.scratch_dir()).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn trusted_trunk_checker_cannot_be_rewritten_by_change() {
    let root = temp_dir("trusted-tool");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    let trunk = init_ratchet_repo(&source);

    // Evil PR exceeds the ratchet AND rewrites scripts/check_ratchet.py to always pass.
    git_ok(&source, &["checkout", "-b", "pr-evil", &trunk]);
    fs::write(source.join("a.txt"), "1\n2\n3\n4\n5\n").unwrap();
    fs::write(
        source.join("scripts").join("check_ratchet.py"),
        "import sys\nsys.exit(0)\n",
    )
    .unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "try to bypass checker"]);
    let pr_evil = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "evil", &source).unwrap();

    // 1. With checker_paths declared, the edit is detected and refused outside a sandbox.
    let guarded = mirror
        .rehearse_next_batch(
            &trunk,
            &[QueuedHead {
                change_id: 999,
                revision: pr_evil.clone(),
            }],
            &[ratchet_check_cmd(
                vec![String::from("scripts/check_ratchet.py")],
                Duration::from_secs(15),
            )],
        )
        .unwrap();
    assert!(!guarded.complete);
    assert_eq!(
        guarded.steps[0].checks[0].verdict,
        CheckVerdict::NotEvaluated
    );
    assert_eq!(
        guarded.steps[0].checks[0].reason,
        Some(NotEvaluatedReason::CheckerModifiedByChange)
    );

    // 2. Even without checker_paths, {tool} executes the trunk's original checker
    //    against {tree}, so the tampered script in {tree} is never executed.
    let isolated = mirror
        .rehearse_next_batch(
            &trunk,
            &[QueuedHead {
                change_id: 999,
                revision: pr_evil,
            }],
            &[ratchet_check_cmd(Vec::new(), Duration::from_secs(15))],
        )
        .unwrap();
    assert!(isolated.is_flagged());
    assert_eq!(isolated.steps[0].checks[0].verdict, CheckVerdict::Fail);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn timed_out_check_is_not_evaluated_and_marks_report_incomplete() {
    let root = temp_dir("timeout");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    let trunk = init_ratchet_repo(&source);
    git_ok(&source, &["checkout", "-b", "pr-1", &trunk]);
    fs::write(source.join("a.txt"), "a1\na2\n").unwrap();
    git_ok(&source, &["add", "a.txt"]);
    git_ok(&source, &["commit", "-m", "small change"]);
    let pr_1 = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "timeout", &source).unwrap();
    let slow_check = TrunkCheckCommand {
        spec: CandidateCheckSpec {
            name: String::from("slow-ratchet"),
            class: CheckClass::WholeTree,
            fast: true,
            requires_sandbox: false,
        },
        program: String::from(python_exe()),
        args: vec![
            String::from("-c"),
            String::from("import time; time.sleep(5)"),
        ],
        checker_paths: Vec::new(),
        timeout: Duration::from_millis(100),
        sandbox: None,
    };

    let report = mirror
        .rehearse_next_batch(
            &trunk,
            &[QueuedHead {
                change_id: 1,
                revision: pr_1,
            }],
            &[slow_check],
        )
        .unwrap();

    assert!(!report.complete);
    assert_eq!(
        report.steps[0].checks[0].verdict,
        CheckVerdict::NotEvaluated
    );
    assert_eq!(
        report.steps[0].checks[0].reason,
        Some(NotEvaluatedReason::TimedOut)
    );
    assert_eq!(
        report.steps[0].status,
        CandidateStatus::Incomplete {
            unevaluated_checks: vec![String::from("slow-ratchet")]
        }
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rejects_program_executed_from_candidate_tree() {
    let root = temp_dir("reject-tree-program");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    let trunk = init_ratchet_repo(&source);
    git_ok(&source, &["checkout", "-b", "pr-1", &trunk]);
    fs::write(source.join("a.txt"), "a1\na2\n").unwrap();
    git_ok(&source, &["add", "a.txt"]);
    git_ok(&source, &["commit", "-m", "small change"]);
    let pr_1 = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "reject-tree", &source).unwrap();
    let untrusted_cmd = TrunkCheckCommand {
        spec: CandidateCheckSpec {
            name: String::from("candidate-exec"),
            class: CheckClass::WholeTree,
            fast: true,
            requires_sandbox: false,
        },
        program: String::from("{tree}/scripts/check_ratchet.py"),
        args: vec![String::from("{tree}")],
        checker_paths: Vec::new(),
        timeout: Duration::from_secs(5),
        sandbox: None,
    };

    let report = mirror
        .rehearse_next_batch(
            &trunk,
            &[QueuedHead {
                change_id: 1,
                revision: pr_1,
            }],
            &[untrusted_cmd],
        )
        .unwrap();

    assert!(!report.complete);
    assert_eq!(
        report.steps[0].checks[0].verdict,
        CheckVerdict::NotEvaluated
    );
    assert_eq!(
        report.steps[0].checks[0].reason,
        Some(NotEvaluatedReason::UntrustedReporter)
    );
    assert!(!report.steps[0].checks[0].used_trusted_trunk_tool);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn trunk_checker_update_after_branch_fork_does_not_suppress_rehearsal() {
    let root = temp_dir("trunk-checker-update");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    let base_trunk = init_ratchet_repo(&source);

    // Branch pr-1 forks from base_trunk and only touches a.txt.
    git_ok(&source, &["checkout", "-b", "pr-1", &base_trunk]);
    fs::write(source.join("a.txt"), "a1\na2\n").unwrap();
    git_ok(&source, &["add", "a.txt"]);
    git_ok(&source, &["commit", "-m", "pr 1 touches a.txt only"]);
    let pr_1 = git_ok(&source, &["rev-parse", "HEAD"]);

    // Trunk advances with an update to scripts/check_ratchet.py after pr-1 forked.
    git_ok(&source, &["checkout", "main"]);
    let mut script = fs::read_to_string(source.join("scripts").join("check_ratchet.py")).unwrap();
    script.push_str("# trunk comment update\n");
    fs::write(source.join("scripts").join("check_ratchet.py"), script).unwrap();
    git_ok(&source, &["add", "scripts/check_ratchet.py"]);
    git_ok(&source, &["commit", "-m", "trunk updates checker"]);
    let new_trunk = git_ok(&source, &["rev-parse", "HEAD"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "trunk-update", &source).unwrap();
    let checks = vec![ratchet_check_cmd(
        vec![String::from("scripts/check_ratchet.py")],
        Duration::from_secs(15),
    )];

    let report = mirror
        .rehearse_next_batch(
            &new_trunk,
            &[QueuedHead {
                change_id: 1,
                revision: pr_1,
            }],
            &checks,
        )
        .unwrap();

    assert!(report.complete);
    assert!(!report.is_flagged());
    assert_eq!(report.steps[0].checks[0].verdict, CheckVerdict::Pass);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn grandchild_holding_output_pipe_does_not_hang_past_timeout() {
    let root = temp_dir("grandchild-pipe");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    let trunk = init_ratchet_repo(&source);
    git_ok(&source, &["checkout", "-b", "pr-1", &trunk]);
    fs::write(source.join("a.txt"), "a1\na2\n").unwrap();
    git_ok(&source, &["add", "a.txt"]);
    git_ok(&source, &["commit", "-m", "small change"]);
    let pr_1 = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "grandchild", &source).unwrap();
    // Spawn a detached helper that keeps stdout/stderr open for 10s, then wait.
    let helper_script = "import subprocess, sys, time; \
        subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)']); \
        time.sleep(10)";
    let check = TrunkCheckCommand {
        spec: CandidateCheckSpec {
            name: String::from("leaky-helper"),
            class: CheckClass::WholeTree,
            fast: true,
            requires_sandbox: false,
        },
        program: String::from(python_exe()),
        args: vec![String::from("-c"), String::from(helper_script)],
        checker_paths: Vec::new(),
        timeout: Duration::from_millis(200),
        sandbox: None,
    };

    let started = std::time::Instant::now();
    let report = mirror
        .rehearse_next_batch(
            &trunk,
            &[QueuedHead {
                change_id: 1,
                revision: pr_1.clone(),
            }],
            &[check],
        )
        .unwrap();
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(5),
        "rehearsal waited {elapsed:?} past the 200ms timeout for a grandchild pipe"
    );
    assert!(!report.complete);
    assert_eq!(
        report.steps[0].checks[0].verdict,
        CheckVerdict::NotEvaluated
    );
    assert_eq!(
        report.steps[0].checks[0].reason,
        Some(NotEvaluatedReason::TimedOut)
    );

    // Also verify that if the check exits 0 immediately while a grandchild keeps
    // stdout open past the deadline, the candidate is marked TimedOut (not Pass).
    let exit_zero_leaky = "import subprocess, sys; \
        subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)'])";
    let check_exit_zero = TrunkCheckCommand {
        spec: CandidateCheckSpec {
            name: String::from("exit-zero-leaky-helper"),
            class: CheckClass::WholeTree,
            fast: true,
            requires_sandbox: false,
        },
        program: String::from(python_exe()),
        args: vec![String::from("-c"), String::from(exit_zero_leaky)],
        checker_paths: Vec::new(),
        timeout: Duration::from_millis(200),
        sandbox: None,
    };
    let report_exit_zero = mirror
        .rehearse_next_batch(
            &trunk,
            &[QueuedHead {
                change_id: 1,
                revision: pr_1,
            }],
            &[check_exit_zero],
        )
        .unwrap();
    assert!(!report_exit_zero.complete);
    assert_eq!(
        report_exit_zero.steps[0].checks[0].verdict,
        CheckVerdict::NotEvaluated
    );
    assert_eq!(
        report_exit_zero.steps[0].checks[0].reason,
        Some(NotEvaluatedReason::TimedOut)
    );

    let _ = fs::remove_dir_all(&root);
}

fn git_ok_with_stdin(dir: &Path, args: &[&str], stdin_bytes: &[u8]) -> String {
    let mut child = Command::new("git")
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn commit_tree_entries(
    dir: &Path,
    parent: Option<&str>,
    entries: &[(&str, &str)],
    message: &str,
) -> String {
    let mut tree_input = Vec::new();
    for (name, content) in entries {
        let blob_oid =
            git_ok_with_stdin(dir, &["hash-object", "-w", "--stdin"], content.as_bytes());
        tree_input.extend_from_slice(format!("100644 blob {blob_oid}\t").as_bytes());
        tree_input.extend_from_slice(name.as_bytes());
        tree_input.push(0);
    }
    let tree_oid = git_ok_with_stdin(dir, &["mktree", "-z"], &tree_input);

    let mut args = vec!["commit-tree", &tree_oid];
    if let Some(parent_oid) = parent {
        args.push("-p");
        args.push(parent_oid);
    }
    args.push("-m");
    args.push(message);

    let out = Command::new("git")
        .current_dir(dir)
        .args(&args)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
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

#[test]
fn preserves_non_ascii_and_edge_whitespace_conflict_paths_and_clean_merges() {
    let root = temp_dir("nul-merge-tree");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    git_ok(&source, &["init", "--bare", "-b", "main"]);

    let unicode_path = "café.txt";
    let leading_space_path = " leading.txt";
    let trailing_space_path = "trailing.txt ";
    let clean_path = "clean.txt";

    let trunk = commit_tree_entries(
        &source,
        None,
        &[
            (unicode_path, "base-unicode\n"),
            (leading_space_path, "base-leading\n"),
            (trailing_space_path, "base-trailing\n"),
            (clean_path, "base-clean\n"),
        ],
        "initial trunk",
    );
    git_ok(&source, &["update-ref", "refs/heads/main", &trunk]);

    let pr_clean = commit_tree_entries(
        &source,
        Some(&trunk),
        &[
            (unicode_path, "base-unicode\n"),
            (leading_space_path, "base-leading\n"),
            (trailing_space_path, "base-trailing\n"),
            (clean_path, "updated-clean\n"),
        ],
        "clean update",
    );
    git_ok(&source, &["update-ref", "refs/heads/pr-clean", &pr_clean]);

    let pr_unicode_left = commit_tree_entries(
        &source,
        Some(&trunk),
        &[
            (unicode_path, "left-unicode\n"),
            (leading_space_path, "base-leading\n"),
            (trailing_space_path, "base-trailing\n"),
            (clean_path, "base-clean\n"),
        ],
        "unicode left",
    );
    git_ok(
        &source,
        &["update-ref", "refs/heads/pr-unicode-left", &pr_unicode_left],
    );

    let pr_unicode_right = commit_tree_entries(
        &source,
        Some(&trunk),
        &[
            (unicode_path, "right-unicode\n"),
            (leading_space_path, "base-leading\n"),
            (trailing_space_path, "base-trailing\n"),
            (clean_path, "base-clean\n"),
        ],
        "unicode right",
    );
    git_ok(
        &source,
        &[
            "update-ref",
            "refs/heads/pr-unicode-right",
            &pr_unicode_right,
        ],
    );

    let pr_space_left = commit_tree_entries(
        &source,
        Some(&trunk),
        &[
            (unicode_path, "base-unicode\n"),
            (leading_space_path, "left-leading\n"),
            (trailing_space_path, "left-trailing\n"),
            (clean_path, "base-clean\n"),
        ],
        "space left",
    );
    git_ok(
        &source,
        &["update-ref", "refs/heads/pr-space-left", &pr_space_left],
    );

    let pr_space_right = commit_tree_entries(
        &source,
        Some(&trunk),
        &[
            (unicode_path, "base-unicode\n"),
            (leading_space_path, "right-leading\n"),
            (trailing_space_path, "right-trailing\n"),
            (clean_path, "base-clean\n"),
        ],
        "space right",
    );
    git_ok(
        &source,
        &["update-ref", "refs/heads/pr-space-right", &pr_space_right],
    );

    let mirror = ManagedMirror::ensure_from_local(&data, "nul-merge-tree", &source).unwrap();

    // 1. Clean cumulative merge across two disjoint changes (exercises exit-0 NUL parsing
    //    and chaining commit-tree OIDs into the next merge-tree step).
    let clean_report = mirror
        .rehearse_next_batch(
            &trunk,
            &[
                QueuedHead {
                    change_id: 1,
                    revision: pr_clean,
                },
                QueuedHead {
                    change_id: 2,
                    revision: pr_unicode_left.clone(),
                },
            ],
            &[],
        )
        .unwrap();
    assert!(!clean_report.is_flagged());
    assert!(clean_report.complete);
    assert_eq!(clean_report.steps.len(), 2);
    for step in &clean_report.steps {
        assert_eq!(step.status, CandidateStatus::CleanTextMergeAndChecksPassed);
        match &step.merge {
            CandidateMergeOutcome::CleanTextMerge { tree_oid } => {
                assert!(!tree_oid.is_empty());
                assert!(!tree_oid.contains('\0'));
            }
            other => panic!("expected CleanTextMerge, got {other:?}"),
        }
    }

    // 2. Non-ASCII filename conflict must report exact unquoted UTF-8 path.
    let unicode_conflict = mirror
        .rehearse_next_batch(
            &trunk,
            &[
                QueuedHead {
                    change_id: 10,
                    revision: pr_unicode_left,
                },
                QueuedHead {
                    change_id: 11,
                    revision: pr_unicode_right,
                },
            ],
            &[],
        )
        .unwrap();
    assert!(unicode_conflict.is_flagged());
    assert!(unicode_conflict.complete);
    assert_eq!(unicode_conflict.steps.len(), 2);
    assert_eq!(
        unicode_conflict.steps[0].status,
        CandidateStatus::CleanTextMergeAndChecksPassed
    );
    assert_eq!(
        unicode_conflict.steps[1].status,
        CandidateStatus::MergeConflict
    );
    assert_eq!(
        unicode_conflict.steps[1].merge,
        CandidateMergeOutcome::Conflict {
            paths: vec![String::from(unicode_path)],
        }
    );
    let unicode_breakage = unicode_conflict.first_breakage.as_ref().unwrap();
    assert_eq!(unicode_breakage.position, 1);
    assert_eq!(unicode_breakage.change_id, 11);
    assert_eq!(
        unicode_breakage.kind,
        BreakageKind::MergeConflict {
            paths: vec![String::from(unicode_path)],
        }
    );

    // 3. Filenames with leading and trailing whitespace must not be trimmed.
    let space_conflict = mirror
        .rehearse_next_batch(
            &trunk,
            &[
                QueuedHead {
                    change_id: 20,
                    revision: pr_space_left,
                },
                QueuedHead {
                    change_id: 21,
                    revision: pr_space_right,
                },
            ],
            &[],
        )
        .unwrap();
    assert!(space_conflict.is_flagged());
    assert!(space_conflict.complete);
    assert_eq!(space_conflict.steps.len(), 2);
    assert_eq!(
        space_conflict.steps[0].status,
        CandidateStatus::CleanTextMergeAndChecksPassed
    );
    assert_eq!(
        space_conflict.steps[1].status,
        CandidateStatus::MergeConflict
    );
    let expected_space_paths = vec![
        String::from(leading_space_path),
        String::from(trailing_space_path),
    ];
    assert_eq!(
        space_conflict.steps[1].merge,
        CandidateMergeOutcome::Conflict {
            paths: expected_space_paths.clone(),
        }
    );
    let space_breakage = space_conflict.first_breakage.as_ref().unwrap();
    assert_eq!(space_breakage.position, 1);
    assert_eq!(space_breakage.change_id, 21);
    assert_eq!(
        space_breakage.kind,
        BreakageKind::MergeConflict {
            paths: expected_space_paths,
        }
    );

    assert_eq!(fs::read_dir(mirror.scratch_dir()).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn checker_paths_are_scoped_per_check_across_batch_steps() {
    let root = temp_dir("scoped-checker-paths");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    let base_trunk = init_ratchet_repo(&source);
    fs::write(
        source.join("scripts").join("check_b.py"),
        r#"import pathlib, sys
tree = pathlib.Path(sys.argv[1])
lines = len((tree / "b.txt").read_text().splitlines())
if lines > 2:
    print(f"b.txt too long: {lines}", file=sys.stderr)
    sys.exit(1)
"#,
    )
    .unwrap();
    git_ok(&source, &["add", "scripts/check_b.py"]);
    git_ok(&source, &["commit", "-m", "add independent check_b"]);
    let trunk = git_ok(&source, &["rev-parse", "HEAD"]);
    assert_ne!(trunk, base_trunk);

    // PR 201 modifies only check_ratchet.py (checker A).
    git_ok(&source, &["checkout", "-b", "pr-201", &trunk]);
    let mut script_a = fs::read_to_string(source.join("scripts").join("check_ratchet.py")).unwrap();
    script_a.push_str("# modified by pr 201\n");
    fs::write(source.join("scripts").join("check_ratchet.py"), script_a).unwrap();
    git_ok(&source, &["add", "scripts/check_ratchet.py"]);
    git_ok(&source, &["commit", "-m", "pr 201 edits checker A"]);
    let pr_201 = git_ok(&source, &["rev-parse", "HEAD"]);

    // PR 202 touches only b.txt and violates check_b (3 > 2).
    git_ok(&source, &["checkout", "-b", "pr-202", &trunk]);
    fs::write(source.join("b.txt"), "b1\nb2\nb3\n").unwrap();
    git_ok(&source, &["add", "b.txt"]);
    git_ok(&source, &["commit", "-m", "pr 202 breaks check_b"]);
    let pr_202 = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "scoped-paths", &source).unwrap();
    let check_a = ratchet_check_cmd(
        vec![String::from("scripts/check_ratchet.py")],
        Duration::from_secs(15),
    );
    let check_b = TrunkCheckCommand {
        spec: CandidateCheckSpec {
            name: String::from("b-line-limit"),
            class: CheckClass::WholeTree,
            fast: true,
            requires_sandbox: false,
        },
        program: String::from(python_exe()),
        args: vec![
            String::from("{tool}/scripts/check_b.py"),
            String::from("{tree}"),
        ],
        checker_paths: vec![String::from("scripts/check_b.py")],
        timeout: Duration::from_secs(15),
        sandbox: None,
    };

    let report = mirror
        .rehearse_next_batch(
            &trunk,
            &[
                QueuedHead {
                    change_id: 201,
                    revision: pr_201,
                },
                QueuedHead {
                    change_id: 202,
                    revision: pr_202,
                },
            ],
            &[check_a, check_b],
        )
        .unwrap();

    assert_eq!(report.steps.len(), 2);
    assert!(!report.complete);

    // Step 0: check_a is refused because PR 201 edited its checker; check_b still passes.
    assert_eq!(report.steps[0].checks[0].check, "file-size-ratchet");
    assert_eq!(
        report.steps[0].checks[0].verdict,
        CheckVerdict::NotEvaluated
    );
    assert_eq!(
        report.steps[0].checks[0].reason,
        Some(NotEvaluatedReason::CheckerModifiedByChange)
    );
    assert_eq!(report.steps[0].checks[1].check, "b-line-limit");
    assert_eq!(report.steps[0].checks[1].verdict, CheckVerdict::Pass);

    // Step 1: check_a remains refused; unrelated check_b still runs and catches PR 202's failure.
    assert_eq!(report.steps[1].checks[0].check, "file-size-ratchet");
    assert_eq!(
        report.steps[1].checks[0].verdict,
        CheckVerdict::NotEvaluated
    );
    assert_eq!(
        report.steps[1].checks[0].reason,
        Some(NotEvaluatedReason::CheckerModifiedByChange)
    );
    assert_eq!(report.steps[1].checks[1].check, "b-line-limit");
    assert_eq!(report.steps[1].checks[1].verdict, CheckVerdict::Fail);
    assert!(report.is_flagged());
    assert_eq!(report.first_breakage.as_ref().unwrap().change_id, 202);

    assert_eq!(fs::read_dir(mirror.scratch_dir()).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rejects_interpreter_candidate_tree_args_and_bare_tree() {
    let root = temp_dir("reject-interpreter-tree-args");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    let trunk = init_ratchet_repo(&source);
    git_ok(&source, &["checkout", "-b", "pr-untrusted", &trunk]);
    fs::write(
        source.join("scripts").join("candidate_script.py"),
        "import sys\nsys.exit(0)\n",
    )
    .unwrap();
    fs::write(source.join("__main__.py"), "import sys\nsys.exit(0)\n").unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "add candidate scripts"]);
    let pr_head = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "reject-args", &source).unwrap();

    let invalid_cases = [
        (
            "tree-subpath-script",
            vec![String::from("{tree}/scripts/candidate_script.py")],
        ),
        ("bare-tree-entrypoint", vec![String::from("{tree}")]),
        (
            "relative-tree-traversal",
            vec![String::from("../trees/step-0/scripts/candidate_script.py")],
        ),
        (
            "tool-script-with-tree-subpath",
            vec![
                String::from("{tool}/scripts/check_ratchet.py"),
                String::from("{tree}/a.txt"),
            ],
        ),
    ];

    for (name, args) in invalid_cases {
        let cmd = TrunkCheckCommand {
            spec: CandidateCheckSpec {
                name: String::from(name),
                class: CheckClass::WholeTree,
                fast: true,
                requires_sandbox: false,
            },
            program: String::from(python_exe()),
            args,
            checker_paths: Vec::new(),
            timeout: Duration::from_secs(5),
            sandbox: None,
        };

        let report = mirror
            .rehearse_next_batch(
                &trunk,
                &[QueuedHead {
                    change_id: 1,
                    revision: pr_head.clone(),
                }],
                &[cmd],
            )
            .unwrap();

        assert!(!report.complete, "case {name} must not be complete");
        let outcome = &report.steps[0].checks[0];
        assert_eq!(
            outcome.verdict,
            CheckVerdict::NotEvaluated,
            "case {name} must be NotEvaluated"
        );
        assert_eq!(
            outcome.reason,
            Some(NotEvaluatedReason::UntrustedReporter),
            "case {name} must fail with UntrustedReporter"
        );
        assert!(!outcome.used_trusted_trunk_tool);
    }

    assert_eq!(fs::read_dir(mirror.scratch_dir()).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn clears_inherited_host_environment_variables() {
    let root = temp_dir("clear-host-env");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    // Cargo always populates CARGO_PKG_NAME and CARGO_MANIFEST_DIR in test runs.
    assert!(std::env::var_os("CARGO_PKG_NAME").is_some());
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());

    let base_trunk = init_ratchet_repo(&source);
    fs::write(
        source.join("scripts").join("check_env.py"),
        r#"import os, sys
leaked = [k for k in ("CARGO_PKG_NAME", "CARGO_MANIFEST_DIR", "CARGO") if k in os.environ]
if leaked:
    print(f"leaked host env vars: {leaked}", file=sys.stderr)
    sys.exit(1)
if "PATH" not in os.environ:
    print("missing allowlisted PATH", file=sys.stderr)
    sys.exit(1)
"#,
    )
    .unwrap();
    git_ok(&source, &["add", "scripts/check_env.py"]);
    git_ok(&source, &["commit", "-m", "add env hygiene checker"]);
    let trunk = git_ok(&source, &["rev-parse", "HEAD"]);
    assert_ne!(trunk, base_trunk);

    git_ok(&source, &["checkout", "-b", "pr-env", &trunk]);
    fs::write(source.join("a.txt"), "a1\na2\n").unwrap();
    git_ok(&source, &["add", "a.txt"]);
    git_ok(&source, &["commit", "-m", "small change"]);
    let pr_head = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "env-clean", &source).unwrap();
    let check = TrunkCheckCommand {
        spec: CandidateCheckSpec {
            name: String::from("env-hygiene"),
            class: CheckClass::WholeTree,
            fast: true,
            requires_sandbox: false,
        },
        program: String::from(python_exe()),
        args: vec![
            String::from("{tool}/scripts/check_env.py"),
            String::from("{tree}"),
        ],
        checker_paths: vec![String::from("scripts/check_env.py")],
        timeout: Duration::from_secs(15),
        sandbox: None,
    };

    let report = mirror
        .rehearse_next_batch(
            &trunk,
            &[QueuedHead {
                change_id: 1,
                revision: pr_head,
            }],
            &[check],
        )
        .unwrap();

    assert!(report.complete);
    assert_eq!(report.steps[0].checks[0].verdict, CheckVerdict::Pass);
    assert_eq!(fs::read_dir(mirror.scratch_dir()).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn materialized_tool_and_tree_dirs_are_read_only_and_cleaned_up() {
    let root = temp_dir("readonly-trees");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    let base_trunk = init_ratchet_repo(&source);
    fs::write(
        source.join("scripts").join("check_readonly.py"),
        r#"import os, pathlib, sys

tool_dir = pathlib.Path(__file__).resolve().parent.parent
tree_dir = pathlib.Path(sys.argv[1])

is_root = hasattr(os, "geteuid") and os.geteuid() == 0
if is_root:
    sys.exit(0)

def expect_readonly_write(path: pathlib.Path, label: str) -> None:
    try:
        path.write_text("mutated\n")
    except PermissionError:
        return
    print(f"expected PermissionError writing {label} ({path})", file=sys.stderr)
    sys.exit(1)

expect_readonly_write(tool_dir / "baseline.txt", "existing tool file")
expect_readonly_write(tree_dir / "a.txt", "existing tree file")
if os.name != "nt":
    expect_readonly_write(tool_dir / "new_tool_file.txt", "new tool file")
    expect_readonly_write(tree_dir / "new_tree_file.txt", "new tree file")
"#,
    )
    .unwrap();
    git_ok(&source, &["add", "scripts/check_readonly.py"]);
    git_ok(&source, &["commit", "-m", "add readonly checker"]);
    let trunk = git_ok(&source, &["rev-parse", "HEAD"]);
    assert_ne!(trunk, base_trunk);

    git_ok(&source, &["checkout", "-b", "pr-ro", &trunk]);
    fs::write(source.join("a.txt"), "a1\na2\n").unwrap();
    git_ok(&source, &["add", "a.txt"]);
    git_ok(&source, &["commit", "-m", "small change"]);
    let pr_head = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "readonly", &source).unwrap();
    let check = TrunkCheckCommand {
        spec: CandidateCheckSpec {
            name: String::from("readonly-enforcement"),
            class: CheckClass::WholeTree,
            fast: true,
            requires_sandbox: false,
        },
        program: String::from(python_exe()),
        args: vec![
            String::from("{tool}/scripts/check_readonly.py"),
            String::from("{tree}"),
        ],
        checker_paths: vec![String::from("scripts/check_readonly.py")],
        timeout: Duration::from_secs(15),
        sandbox: None,
    };

    let report = mirror
        .rehearse_next_batch(
            &trunk,
            &[QueuedHead {
                change_id: 1,
                revision: pr_head,
            }],
            &[check],
        )
        .unwrap();

    assert!(
        report.complete,
        "diagnostic: {:?}",
        report.steps[0].checks[0].diagnostic
    );
    assert_eq!(report.steps[0].checks[0].verdict, CheckVerdict::Pass);
    assert_eq!(
        fs::read_dir(mirror.scratch_dir()).unwrap().count(),
        0,
        "ScratchGuard must cleanly remove read-only materialized trees"
    );
    let _ = fs::remove_dir_all(&root);
}
