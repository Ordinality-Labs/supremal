use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use forge_core::culprit::{MAX_REPAIR_CANDIDATES, RepairCandidate, RepairOutcome, find_repair};
use forge_core::trunk::CheckVerdict;
use forge_git::{GitError, ManagedMirror, TrialMergeScratch};

static NEXT_BENCH_DIR: AtomicU64 = AtomicU64::new(0);

const RATCHET_FILE: &str = "docs/prototypes/app.js";
const BASELINE_FILE: &str = "scripts/file-size-ratchet-baseline.json";

fn temp_dir(label: &str) -> PathBuf {
    let id = NEXT_BENCH_DIR.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "supremal-repair-bench-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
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

fn make_js_file(line_count: usize, tag: &str) -> String {
    let mut out = String::new();
    for i in 1..=line_count {
        out.push_str(&format!("const line_{i} = \"{tag}-{i}\";\n"));
    }
    out
}

fn make_baseline_json(expected_lines: usize) -> String {
    format!("{{\n  \"{RATCHET_FILE}\": {expected_lines}\n}}\n")
}

fn write_repo_file(repo: &Path, rel: &str, contents: &str) {
    let full = repo.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, contents).unwrap();
}

/// Evaluate the file-size ratchet check directly on a merged tree inside a
/// live `TrialMergeScratch` without checking files out or using shell scripts.
fn check_ratchet_in_scratch(scratch: &TrialMergeScratch<'_>) -> Result<CheckVerdict, GitError> {
    if !scratch.result().clean {
        return Ok(CheckVerdict::Fail);
    }
    let Some(tree_oid) = scratch.result().tree_oid.as_deref() else {
        return Ok(CheckVerdict::NotEvaluated);
    };

    let baseline_out = scratch
        .git_command(&["show", &format!("{tree_oid}:{BASELINE_FILE}")])
        .output()?;
    if !baseline_out.status.success() {
        return Ok(CheckVerdict::Fail);
    }
    let baseline: BTreeMap<String, usize> = match serde_json::from_slice(&baseline_out.stdout) {
        Ok(parsed) => parsed,
        Err(_) => return Ok(CheckVerdict::Fail),
    };

    for (path, expected_lines) in baseline {
        let file_out = scratch
            .git_command(&["show", &format!("{tree_oid}:{path}")])
            .output()?;
        if !file_out.status.success() {
            return Ok(CheckVerdict::Fail);
        }
        let actual_lines = String::from_utf8_lossy(&file_out.stdout).lines().count();
        if actual_lines != expected_lines {
            return Ok(CheckVerdict::Fail);
        }
    }

    Ok(CheckVerdict::Pass)
}

fn evaluate_candidate(mirror: &ManagedMirror, trunk_oid: &str, head_oid: &str) -> CheckVerdict {
    match mirror.trial_merge_with_scratch(trunk_oid, head_oid, check_ratchet_in_scratch) {
        Ok(verdict) => verdict,
        Err(_) => CheckVerdict::NotEvaluated,
    }
}

struct BenchmarkFixture {
    root: PathBuf,
    mirror: ManagedMirror,
    trunk_oid: String,
    rev_5092_1741: String,
    rev_5092_1738: String,
    non_repair_revs: Vec<(u64, String)>,
    conflict_revs: Vec<(u64, String)>,
    unrelated_revs: Vec<(u64, String)>,
}

fn build_20_pr_fixture(label: &str) -> BenchmarkFixture {
    let root = temp_dir(label);
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    git_ok(&source, &["init", "-b", "main"]);
    git_ok(&source, &["config", "user.name", "Supremal Benchmark"]);
    git_ok(
        &source,
        &["config", "user.email", "benchmark@example.invalid"],
    );

    // Base commit: intact ratchet (120 lines == baseline 120).
    write_repo_file(&source, RATCHET_FILE, &make_js_file(120, "base"));
    write_repo_file(&source, BASELINE_FILE, &make_baseline_json(120));
    write_repo_file(&source, "README.md", "initial\n");
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "base: intact ratchet"]);
    let base_oid = git_ok(&source, &["rev-parse", "HEAD"]);

    // Broken trunk tip (simulates PR #4851 landing with ratchet skipped):
    // app.js grows to 150 lines while baseline remains 120.
    write_repo_file(&source, RATCHET_FILE, &make_js_file(150, "trunk-4851"));
    git_ok(&source, &["add", RATCHET_FILE]);
    git_ok(
        &source,
        &["commit", "-m", "trunk: grow app.js without baseline update"],
    );
    let trunk_oid = git_ok(&source, &["rev-parse", "HEAD"]);

    // PR #5092 17:38 (failing revision): updates baseline to stale count 140.
    git_ok(&source, &["checkout", "-b", "pr-5092-1738", &base_oid]);
    write_repo_file(&source, BASELINE_FILE, &make_baseline_json(140));
    git_ok(&source, &["add", BASELINE_FILE]);
    git_ok(&source, &["commit", "-m", "pr 5092 17:38 stale baseline"]);
    let rev_5092_1738 = git_ok(&source, &["rev-parse", "HEAD"]);

    // PR #5092 17:41 (repairing revision): updates baseline to 150.
    git_ok(&source, &["checkout", "-b", "pr-5092-1741", &base_oid]);
    write_repo_file(&source, BASELINE_FILE, &make_baseline_json(150));
    git_ok(&source, &["add", BASELINE_FILE]);
    git_ok(&source, &["commit", "-m", "pr 5092 17:41 repair baseline"]);
    let rev_5092_1741 = git_ok(&source, &["rev-parse", "HEAD"]);

    // 4 conflicting branches: branched from base, editing app.js in the same region as trunk.
    let mut conflict_revs = Vec::new();
    for i in 0..4_u64 {
        let pr = 5100 + i;
        let branch = format!("pr-{pr}-conflict");
        git_ok(&source, &["checkout", "-b", &branch, &base_oid]);
        write_repo_file(
            &source,
            RATCHET_FILE,
            &make_js_file(130 + i as usize, &format!("conflict-{pr}")),
        );
        git_ok(&source, &["add", RATCHET_FILE]);
        git_ok(&source, &["commit", "-m", &format!("pr {pr} conflict")]);
        conflict_revs.push((pr, git_ok(&source, &["rev-parse", "HEAD"])));
    }

    // 15 non-repairing branches touching the failing files (clean merges, wrong baseline).
    let mut non_repair_revs = Vec::new();
    for i in 0..15_u64 {
        let pr = 5200 + i;
        let branch = format!("pr-{pr}-nonrepair");
        git_ok(&source, &["checkout", "-b", &branch, &base_oid]);
        write_repo_file(
            &source,
            BASELINE_FILE,
            &make_baseline_json(121 + i as usize),
        );
        git_ok(&source, &["add", BASELINE_FILE]);
        git_ok(&source, &["commit", "-m", &format!("pr {pr} wrong count")]);
        non_repair_revs.push((pr, git_ok(&source, &["rev-parse", "HEAD"])));
    }

    // 2 unrelated branches touching only README.md.
    let mut unrelated_revs = Vec::new();
    for i in 0..2_u64 {
        let pr = 5300 + i;
        let branch = format!("pr-{pr}-unrelated");
        git_ok(&source, &["checkout", "-b", &branch, &trunk_oid]);
        write_repo_file(&source, "README.md", &format!("unrelated change {pr}\n"));
        git_ok(&source, &["add", "README.md"]);
        git_ok(&source, &["commit", "-m", &format!("pr {pr} unrelated")]);
        unrelated_revs.push((pr, git_ok(&source, &["rev-parse", "HEAD"])));
    }

    git_ok(&source, &["checkout", "main"]);
    let mirror = ManagedMirror::ensure_from_local(&data, "ordinality-bench", &source).unwrap();

    BenchmarkFixture {
        root,
        mirror,
        trunk_oid,
        rev_5092_1741,
        rev_5092_1738,
        non_repair_revs,
        conflict_revs,
        unrelated_revs,
    }
}

fn p95_duration(samples: &[Duration]) -> Duration {
    assert!(!samples.is_empty());
    let mut sorted = samples.to_vec();
    sorted.sort();
    let idx = ((0.95 * sorted.len() as f64).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

#[test]
fn bare_mirror_20_pr_repair_benchmark_achieves_full_recall_zero_fp_and_under_60s_p95() {
    let fixture = build_20_pr_fixture("20pr");

    // Confirm broken trunk tip itself fails the ratchet check.
    assert_eq!(
        evaluate_candidate(&fixture.mirror, &fixture.trunk_oid, &fixture.trunk_oid),
        CheckVerdict::Fail
    );

    // Build a 20-touching-PR + 2-unrelated-PR candidate list with PR #5092 17:41
    // at rank 20 (worst-case scan depth) alongside 17:38, 4 conflicts, and 14 non-repairs.
    let mut worst_case_candidates: Vec<RepairCandidate<&str>> = Vec::new();
    for (pr, rev) in &fixture.unrelated_revs {
        worst_case_candidates.push(RepairCandidate {
            pr_number: *pr,
            revision: rev.as_str(),
            touches_failing_file: false,
        });
    }
    for (pr, rev) in &fixture.conflict_revs {
        worst_case_candidates.push(RepairCandidate {
            pr_number: *pr,
            revision: rev.as_str(),
            touches_failing_file: true,
        });
    }
    worst_case_candidates.push(RepairCandidate {
        pr_number: 5092,
        revision: fixture.rev_5092_1738.as_str(),
        touches_failing_file: true,
    });
    for (pr, rev) in fixture.non_repair_revs.iter().take(14) {
        worst_case_candidates.push(RepairCandidate {
            pr_number: *pr,
            revision: rev.as_str(),
            touches_failing_file: true,
        });
    }
    worst_case_candidates.push(RepairCandidate {
        pr_number: 5092,
        revision: fixture.rev_5092_1741.as_str(),
        touches_failing_file: true,
    });
    assert_eq!(
        worst_case_candidates
            .iter()
            .filter(|c| c.touches_failing_file)
            .count(),
        MAX_REPAIR_CANDIDATES
    );

    // Positive case 1: PR #5092 17:41 at rank 20.
    let mut positive_hits = 0_usize;
    let outcome_rank_20 = find_repair(&worst_case_candidates, |c| {
        evaluate_candidate(&fixture.mirror, &fixture.trunk_oid, c.revision)
    });
    assert_eq!(
        outcome_rank_20,
        RepairOutcome::Found {
            pr_number: 5092,
            revision: fixture.rev_5092_1741.as_str(),
        }
    );
    positive_hits += 1;

    // Positive case 2: PR #5092 17:41 newest-first ahead of 17:38.
    let mut newest_candidates = vec![RepairCandidate {
        pr_number: 5092,
        revision: fixture.rev_5092_1741.as_str(),
        touches_failing_file: true,
    }];
    newest_candidates.extend(worst_case_candidates.iter().take(20).copied());
    let outcome_newest = find_repair(&newest_candidates, |c| {
        evaluate_candidate(&fixture.mirror, &fixture.trunk_oid, c.revision)
    });
    assert_eq!(
        outcome_newest,
        RepairOutcome::Found {
            pr_number: 5092,
            revision: fixture.rev_5092_1741.as_str(),
        }
    );
    positive_hits += 1;
    assert_eq!(positive_hits, 2, "expected 100% recall on positive suites");

    // Negative case: 20 touching PRs (including 17:38, 4 conflicts, 15 non-repairs),
    // no 17:41 revision -> must return NoneFound with 0 false positives.
    let mut negative_candidates: Vec<RepairCandidate<&str>> = Vec::new();
    for (pr, rev) in &fixture.conflict_revs {
        negative_candidates.push(RepairCandidate {
            pr_number: *pr,
            revision: rev.as_str(),
            touches_failing_file: true,
        });
    }
    negative_candidates.push(RepairCandidate {
        pr_number: 5092,
        revision: fixture.rev_5092_1738.as_str(),
        touches_failing_file: true,
    });
    for (pr, rev) in &fixture.non_repair_revs {
        negative_candidates.push(RepairCandidate {
            pr_number: *pr,
            revision: rev.as_str(),
            touches_failing_file: true,
        });
    }
    assert_eq!(negative_candidates.len(), MAX_REPAIR_CANDIDATES);

    let negative_outcome = find_repair(&negative_candidates, |c| {
        evaluate_candidate(&fixture.mirror, &fixture.trunk_oid, c.revision)
    });
    assert_eq!(
        negative_outcome,
        RepairOutcome::NoneFound {
            tested: MAX_REPAIR_CANDIDATES,
        }
    );

    // Repeated 20-PR worst-case latency benchmark (5 runs).
    let mut durations = Vec::with_capacity(5);
    for _ in 0..5 {
        let start = Instant::now();
        let outcome = find_repair(&worst_case_candidates, |c| {
            evaluate_candidate(&fixture.mirror, &fixture.trunk_oid, c.revision)
        });
        durations.push(start.elapsed());
        assert_eq!(
            outcome,
            RepairOutcome::Found {
                pr_number: 5092,
                revision: fixture.rev_5092_1741.as_str(),
            }
        );
    }

    let p95 = p95_duration(&durations);
    assert!(
        p95 < Duration::from_secs(60),
        "20-PR bare-mirror p95 latency exceeded 60s budget: {p95:?}"
    );

    // Scratch directory must be completely empty after all evaluations.
    assert!(
        fs::read_dir(fixture.mirror.scratch_dir())
            .unwrap()
            .next()
            .is_none(),
        "scratch directory was not cleaned up"
    );

    let _ = fs::remove_dir_all(&fixture.root);
}

#[test]
fn trial_merge_with_scratch_rejects_option_injection_and_cleans_scratch_on_error() {
    let fixture = build_20_pr_fixture("scratch-guard");

    assert!(matches!(
        fixture
            .mirror
            .trial_merge_with_scratch("--help", "HEAD", |_| Ok(())),
        Err(GitError::InvalidArg(_))
    ));

    let err = fixture.mirror.trial_merge_with_scratch(
        &fixture.trunk_oid,
        &fixture.rev_5092_1741,
        |scratch| {
            assert!(scratch.result().clean);
            assert!(scratch.scratch_objects().exists());
            Err::<(), GitError>(GitError::InvalidArg(
                "intentional callback error".to_owned(),
            ))
        },
    );
    assert!(matches!(err, Err(GitError::InvalidArg(_))));
    assert!(
        fs::read_dir(fixture.mirror.scratch_dir())
            .unwrap()
            .next()
            .is_none(),
        "scratch directory was not cleaned up after callback error"
    );

    let _ = fs::remove_dir_all(&fixture.root);
}
