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

const DERIVED_BASELINE_PATH: &str = "scripts/file-size-ratchet-baseline.json";

const DERIVED_RATCHET_CHECK_PY: &str = r#"import json, pathlib, sys
tree = pathlib.Path(sys.argv[1])
data = json.loads((tree / sys.argv[2]).read_text())
limit = data["max_lines"]
counts = {
    p.name: len(p.read_text().splitlines())
    for p in tree.glob("*.txt")
}
assert data["allowlist"] == {p: n for p, n in counts.items() if n > limit}, (data, counts)
"#;

fn large_file_body() -> String {
    (1..=1000)
        .map(|n| format!("line {n}\n"))
        .collect::<String>()
}

fn write_ratchet_baseline(dir: &Path, lines: usize) {
    fs::create_dir_all(dir.join("scripts")).unwrap();
    let json = format!(
        "{{\n  \"max_lines\": 500,\n  \"allowlist\": {{\n    \"large.txt\": {lines}\n  }}\n}}\n"
    );
    fs::write(dir.join(DERIVED_BASELINE_PATH), json).unwrap();
}

fn init_derived_ratchet_repo(dir: &Path) -> (String, String) {
    git_ok(dir, &["init", "-b", "main"]);
    git_ok(dir, &["config", "user.name", "Test"]);
    git_ok(dir, &["config", "user.email", "test@example.invalid"]);

    let base_text = large_file_body();
    fs::write(dir.join("large.txt"), &base_text).unwrap();
    fs::write(dir.join("other.txt"), "o1\n").unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("src").join("lib.rs"),
        "pub fn val() -> u32 { 1 }\n",
    )
    .unwrap();
    fs::create_dir_all(dir.join("scripts")).unwrap();
    fs::write(
        dir.join("scripts").join("check_ratchet.py"),
        DERIVED_RATCHET_CHECK_PY,
    )
    .unwrap();
    write_ratchet_baseline(dir, 1000);

    let config = format!(
        r#"{{
  "derived_files": [
    {{
      "path": "{DERIVED_BASELINE_PATH}",
      "rule": "add_differences",
      "format": "file_size_ratchet",
      "check": ["{py}", "{{tool}}/scripts/check_ratchet.py", "{{tree}}", "{{path}}"]
    }}
  ]
}}
"#,
        py = python_exe()
    );
    fs::write(dir.join(".supremal.json"), config).unwrap();

    git_ok(dir, &["add", "."]);
    git_ok(dir, &["commit", "-m", "initial trunk with derived config"]);
    let trunk = git_ok(dir, &["rev-parse", "HEAD"]);
    (trunk, base_text)
}

fn derived_whole_tree_check() -> TrunkCheckCommand {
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
            String::from(DERIVED_BASELINE_PATH),
        ],
        checker_paths: vec![String::from("scripts/check_ratchet.py")],
        timeout: Duration::from_secs(15),
        sandbox: None,
    }
}

#[test]
fn rehearses_conflicting_ratchet_baseline_in_either_order_and_continues_to_third_member() {
    let root = temp_dir("derived-both-orders");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    let (trunk, base_text) = init_derived_ratchet_repo(&source);

    // Branch A adds 2 lines at the top of large.txt and updates baseline to 1002.
    git_ok(&source, &["checkout", "-b", "branch-a", &trunk]);
    fs::write(source.join("large.txt"), format!("a1\na2\n{base_text}")).unwrap();
    write_ratchet_baseline(&source, 1002);
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "branch A"]);
    let head_a = git_ok(&source, &["rev-parse", "HEAD"]);

    // Branch B adds 1 line at the bottom of large.txt and updates baseline to 1001.
    git_ok(&source, &["checkout", "-b", "branch-b", &trunk]);
    fs::write(source.join("large.txt"), format!("{base_text}b1\n")).unwrap();
    write_ratchet_baseline(&source, 1001);
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "branch B"]);
    let head_b = git_ok(&source, &["rev-parse", "HEAD"]);

    // Branch C is queued behind A and B and edits other.txt.
    git_ok(&source, &["checkout", "-b", "branch-c", &trunk]);
    fs::write(source.join("other.txt"), "o1\no2\n").unwrap();
    git_ok(&source, &["add", "other.txt"]);
    git_ok(&source, &["commit", "-m", "branch C"]);
    let head_c = git_ok(&source, &["rev-parse", "HEAD"]);

    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "derived-orders", &source).unwrap();
    let refs_before = git_ok(mirror.mirror_dir(), &["for-each-ref"]);

    // Also include a second fast whole-tree check that asserts branch C is evaluated
    // against the rebuilt 1003-line tree when present.
    let checks = vec![
        derived_whole_tree_check(),
        TrunkCheckCommand {
            spec: CandidateCheckSpec {
                name: String::from("verify-third-sees-rebuilt"),
                class: CheckClass::WholeTree,
                fast: true,
                requires_sandbox: false,
            },
            program: String::from(python_exe()),
            args: vec![
                String::from("-c"),
                String::from(
                    "import json, pathlib, sys; t = pathlib.Path(sys.argv[1]); \
                     other = (t / 'other.txt').read_text(); \
                     data = json.loads((t / 'scripts/file-size-ratchet-baseline.json').read_text()); \
                     assert ('o2' not in other) or data['allowlist']['large.txt'] == 1003, (other, data)",
                ),
                String::from("{tree}"),
            ],
            checker_paths: Vec::new(),
            timeout: Duration::from_secs(15),
            sandbox: None,
        },
    ];

    let orders = [
        vec![
            QueuedHead {
                change_id: 1,
                revision: head_a.clone(),
            },
            QueuedHead {
                change_id: 2,
                revision: head_b.clone(),
            },
            QueuedHead {
                change_id: 3,
                revision: head_c.clone(),
            },
        ],
        vec![
            QueuedHead {
                change_id: 2,
                revision: head_b,
            },
            QueuedHead {
                change_id: 1,
                revision: head_a,
            },
            QueuedHead {
                change_id: 3,
                revision: head_c,
            },
        ],
    ];

    for queue in orders {
        let report = mirror.rehearse_next_batch(&trunk, &queue, &checks).unwrap();
        assert!(report.complete, "expected complete rehearsal: {report:?}");
        assert!(!report.is_flagged(), "unexpected breakage: {report:?}");
        assert_eq!(report.covered_members, 3);
        assert_eq!(report.total_members, 3);
        assert!(matches!(
            report.steps[0].merge,
            CandidateMergeOutcome::CleanTextMerge { .. }
        ));
        assert!(matches!(
            &report.steps[1].merge,
            CandidateMergeOutcome::DerivedRebuilt { rebuilt_paths, .. }
                if rebuilt_paths == &[DERIVED_BASELINE_PATH]
        ));
        assert!(matches!(
            report.steps[2].merge,
            CandidateMergeOutcome::CleanTextMerge { .. }
        ));
        for step in &report.steps {
            assert_eq!(step.status, CandidateStatus::CleanTextMergeAndChecksPassed);
            assert_eq!(step.checks.len(), 2);
            assert!(step.checks.iter().all(|c| c.verdict == CheckVerdict::Pass));
        }
    }

    // Mirror refs, source repo, scratch dir, and worktrees dir must remain untouched/clean.
    assert_eq!(git_ok(mirror.mirror_dir(), &["for-each-ref"]), refs_before);
    assert_eq!(git_ok(&source, &["rev-parse", "HEAD"]), trunk);
    assert_eq!(git_ok(&source, &["status", "--porcelain"]), "");
    assert_eq!(fs::read_dir(mirror.scratch_dir()).unwrap().count(), 0);
    assert_eq!(fs::read_dir(mirror.worktrees_dir()).unwrap().count(), 0);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rehearsal_rejects_regenerated_cap_exceeding_looseness_budget() {
    let root = temp_dir("derived-looseness-refused");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    git_ok(&source, &["init", "-b", "main"]);
    git_ok(&source, &["config", "user.name", "Test"]);
    git_ok(&source, &["config", "user.email", "test@example.invalid"]);
    fs::write(source.join("caps.json"), "{\"a\": 10}\n").unwrap();
    fs::write(source.join("src.txt"), "base\n").unwrap();
    fs::create_dir_all(source.join("scripts")).unwrap();
    // Generator tries to loosen cap "a" from 10 to 12 when no branch raised it.
    fs::write(
        source.join("scripts").join("gen.py"),
        "import json; print(json.dumps({'a': 12}))\n",
    )
    .unwrap();
    fs::write(
        source.join("scripts").join("check.py"),
        "import sys; sys.exit(0)\n",
    )
    .unwrap();
    fs::write(
        source.join(".supremal.json"),
        format!(
            r#"{{
  "derived_files": [
    {{
      "path": "caps.json",
      "rule": "regenerate",
      "generate": ["{py}", "{{tool}}/scripts/gen.py", "{{tree}}"],
      "check": ["{py}", "{{tool}}/scripts/check.py", "{{tree}}"]
    }}
  ]
}}
"#,
            py = python_exe()
        ),
    )
    .unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "trunk with regenerate rule"]);
    let trunk = git_ok(&source, &["rev-parse", "HEAD"]);

    git_ok(&source, &["checkout", "-b", "pr-1", &trunk]);
    fs::write(source.join("src.txt"), "base\nchange 1\n").unwrap();
    git_ok(&source, &["add", "src.txt"]);
    git_ok(&source, &["commit", "-m", "pr 1"]);
    let pr_1 = git_ok(&source, &["rev-parse", "HEAD"]);

    git_ok(&source, &["checkout", "-b", "pr-2", &trunk]);
    fs::write(source.join("other.txt"), "change 2\n").unwrap();
    git_ok(&source, &["add", "other.txt"]);
    git_ok(&source, &["commit", "-m", "pr 2"]);
    let pr_2 = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "looseness", &source).unwrap();
    let report = mirror
        .rehearse_next_batch(
            &trunk,
            &[
                QueuedHead {
                    change_id: 10,
                    revision: pr_1,
                },
                QueuedHead {
                    change_id: 20,
                    revision: pr_2,
                },
            ],
            &[],
        )
        .unwrap();

    assert!(report.is_flagged());
    assert!(!report.complete);
    assert_eq!(report.covered_members, 1);
    assert_eq!(report.total_members, 2);
    assert!(matches!(
        &report.steps[0].status,
        CandidateStatus::DerivedResolutionFailed { path, reason }
            if path == "caps.json" && reason.contains("caps exceed the budget")
    ));
    let breakage = report.first_breakage.as_ref().unwrap();
    assert_eq!(breakage.position, 0);
    assert_eq!(breakage.change_id, 10);
    assert!(matches!(
        &breakage.kind,
        BreakageKind::DerivedResolutionFailed { path, reason }
            if path == "caps.json" && reason.contains("caps exceed the budget")
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rehearsal_flags_derived_check_failure_and_halts_trailing_members() {
    let root = temp_dir("derived-check-failed");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    let (trunk, base_text) = init_derived_ratchet_repo(&source);

    // Branch A adds 2 lines to large.txt but only bumps baseline by 1 (1001).
    git_ok(&source, &["checkout", "-b", "branch-a", &trunk]);
    fs::write(source.join("large.txt"), format!("a1\na2\n{base_text}")).unwrap();
    write_ratchet_baseline(&source, 1001);
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "branch A undercounts"]);
    let head_a = git_ok(&source, &["rev-parse", "HEAD"]);

    // Branch B adds 1 line and bumps baseline by 1 (1001) -> combined baseline is 1002
    // while actual file has 1003 lines, so the derived per-rule check fails.
    git_ok(&source, &["checkout", "-b", "branch-b", &trunk]);
    fs::write(source.join("large.txt"), format!("{base_text}b1\n")).unwrap();
    write_ratchet_baseline(&source, 1001);
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "branch B"]);
    let head_b = git_ok(&source, &["rev-parse", "HEAD"]);

    git_ok(&source, &["checkout", "-b", "branch-c", &trunk]);
    fs::write(source.join("other.txt"), "o1\no2\n").unwrap();
    git_ok(&source, &["add", "other.txt"]);
    git_ok(&source, &["commit", "-m", "branch C"]);
    let head_c = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "derived-check-fail", &source).unwrap();
    let report = mirror
        .rehearse_next_batch(
            &trunk,
            &[
                QueuedHead {
                    change_id: 1,
                    revision: head_a,
                },
                QueuedHead {
                    change_id: 2,
                    revision: head_b,
                },
                QueuedHead {
                    change_id: 3,
                    revision: head_c,
                },
            ],
            &[],
        )
        .unwrap();

    assert!(report.is_flagged());
    assert!(!report.complete);
    assert_eq!(report.covered_members, 2);
    assert_eq!(report.total_members, 3);
    assert!(matches!(
        &report.steps[1].status,
        CandidateStatus::DerivedResolutionFailed { path, reason }
            if path == DERIVED_BASELINE_PATH && reason.contains("check failed")
    ));
    let breakage = report.first_breakage.as_ref().unwrap();
    assert_eq!(breakage.position, 1);
    assert_eq!(breakage.change_id, 2);
    assert!(matches!(
        &breakage.kind,
        BreakageKind::DerivedResolutionFailed { path, .. }
            if path == DERIVED_BASELINE_PATH
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rehearsal_halts_on_non_derived_source_conflict_and_ignores_queued_config_edits() {
    let root = temp_dir("derived-source-conflict");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    let (trunk, _) = init_derived_ratchet_repo(&source);

    // Branch A edits src/lib.rs AND tries to add src/lib.rs to .supremal.json.
    git_ok(&source, &["checkout", "-b", "branch-a", &trunk]);
    fs::write(
        source.join("src").join("lib.rs"),
        "pub fn val() -> u32 { 2 }\n",
    )
    .unwrap();
    fs::write(
        source.join(".supremal.json"),
        format!(
            r#"{{
  "derived_files": [
    {{
      "path": "src/lib.rs",
      "rule": "add_differences",
      "check": ["{py}", "{{tool}}/scripts/check_ratchet.py", "{{tree}}", "{{path}}"]
    }}
  ]
}}
"#,
            py = python_exe()
        ),
    )
    .unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "branch A"]);
    let head_a = git_ok(&source, &["rev-parse", "HEAD"]);

    // Branch B edits src/lib.rs conflictingly.
    git_ok(&source, &["checkout", "-b", "branch-b", &trunk]);
    fs::write(
        source.join("src").join("lib.rs"),
        "pub fn val() -> u32 { 3 }\n",
    )
    .unwrap();
    git_ok(&source, &["add", "src/lib.rs"]);
    git_ok(&source, &["commit", "-m", "branch B"]);
    let head_b = git_ok(&source, &["rev-parse", "HEAD"]);

    git_ok(&source, &["checkout", "-b", "branch-c", &trunk]);
    fs::write(source.join("other.txt"), "o1\no2\n").unwrap();
    git_ok(&source, &["add", "other.txt"]);
    git_ok(&source, &["commit", "-m", "branch C"]);
    let head_c = git_ok(&source, &["rev-parse", "HEAD"]);
    git_ok(&source, &["checkout", "main"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "source-conflict", &source).unwrap();
    let report = mirror
        .rehearse_next_batch(
            &trunk,
            &[
                QueuedHead {
                    change_id: 1,
                    revision: head_a,
                },
                QueuedHead {
                    change_id: 2,
                    revision: head_b,
                },
                QueuedHead {
                    change_id: 3,
                    revision: head_c,
                },
            ],
            &[derived_whole_tree_check()],
        )
        .unwrap();

    assert!(report.is_flagged());
    assert!(!report.complete);
    assert_eq!(report.covered_members, 2);
    assert_eq!(report.total_members, 3);
    assert_eq!(report.steps[1].status, CandidateStatus::MergeConflict);
    let breakage = report.first_breakage.as_ref().unwrap();
    assert_eq!(breakage.position, 1);
    assert_eq!(breakage.change_id, 2);
    assert_eq!(
        breakage.kind,
        BreakageKind::MergeConflict {
            paths: vec![String::from("src/lib.rs")],
        }
    );

    let _ = fs::remove_dir_all(&root);
}
