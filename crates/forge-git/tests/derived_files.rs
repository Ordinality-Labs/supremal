use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use forge_core::batch_rehearsal::CandidateCheckSpec;
use forge_core::check_class::CheckClass;
use forge_core::derived::LooserCap;
use forge_core::refresh::{RefreshAvoided, RefreshContext};
use forge_git::derived::{DerivedMergeError, DerivedPatch};
use forge_git::refresh::RefreshPreparation;
use forge_git::{ManagedMirror, TrunkCheckCommand};
use serde_json::{Value, json};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
const BASELINE: &str = "scripts/file-size-ratchet-baseline.json";
const CONFIG: &str = ".supremal.json";
const NEAR: RefreshContext = RefreshContext {
    near_landing: true,
    incident_open: false,
};
const CHECK: &str = r#"
import json, pathlib, sys
tree = pathlib.Path(sys.argv[1])
data = json.loads((tree / sys.argv[2]).read_text())
limit = data["max_lines"]
counts = {
    p.name: len(p.read_text().splitlines())
    for p in tree.glob("*.txt")
}
assert data["allowlist"] == {p: n for p, n in counts.items() if n > limit}, data
"#;

fn conflicting_ratchet() -> (Repo, String, String) {
    let repo = Repo::new();
    let base = large_file();
    repo.write("large.txt", &base);
    repo.write("check.py", CHECK);
    repo.config(BASELINE, "add_differences", Some("file_size_ratchet"), None);
    repo.baseline(1000);
    repo.commit("base");
    repo.git(&["switch", "-c", "change"]);
    repo.write(
        "large.txt",
        format!("change added 1\nchange added 2\n{base}"),
    );
    repo.baseline(1002);
    let head = repo.commit("change");
    repo.git(&["switch", "main"]);
    repo.write("large.txt", format!("{base}trunk added\n"));
    repo.baseline(1001);
    let trunk = repo.commit("trunk");
    (repo, trunk, head)
}

fn refresh_check(args: Vec<String>) -> TrunkCheckCommand {
    TrunkCheckCommand {
        spec: CandidateCheckSpec {
            name: "ratchet".into(),
            class: CheckClass::WholeTree,
            fast: true,
            requires_sandbox: false,
        },
        program: python().to_owned(),
        args,
        checker_paths: vec!["check.py".into()],
        timeout: Duration::from_secs(10),
        sandbox: None,
    }
}

#[test]
fn refresh_resolves_only_derived_conflicts_and_checks_the_candidate() {
    let (repo, trunk, head) = conflicting_ratchet();
    let mirror = repo.mirror();
    let refs = mirror_refs(&mirror);
    let check = refresh_check(vec![
        "{tool}/check.py".into(),
        "{tree}".into(),
        BASELINE.into(),
    ]);
    let RefreshPreparation::Ready(ready) = mirror
        .prepare_refresh(&trunk, &head, NEAR, std::slice::from_ref(&check))
        .unwrap()
    else {
        panic!("expected the derived conflict to be resolved and rehearsed");
    };
    assert_eq!(ready.head(), head);
    assert_eq!(ready.trunk(), trunk);
    assert_eq!(
        mirror
            .rev_parse(&format!("{}^1", ready.candidate()))
            .unwrap(),
        head
    );
    assert_eq!(
        mirror
            .rev_parse(&format!("{}^2", ready.candidate()))
            .unwrap(),
        trunk
    );

    assert_eq!(mirror_refs(&mirror), refs);
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), trunk);
}

#[test]
fn refresh_refuses_a_candidate_that_fails_its_rehearsal() {
    let (repo, trunk, head) = conflicting_ratchet();
    let mirror = repo.mirror();
    let refs = mirror_refs(&mirror);
    let failing = refresh_check(vec!["-c".into(), "raise SystemExit(1)".into()]);
    assert!(matches!(
        mirror
            .prepare_refresh(&trunk, &head, NEAR, &[failing])
            .unwrap(),
        RefreshPreparation::RehearsalDidNotPass
    ));
    assert_eq!(mirror_refs(&mirror), refs);
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), trunk);
}

#[test]
fn refresh_avoids_clean_and_blocked_branches_and_packets_source_conflicts() {
    let repo = Repo::new();
    repo.write("source.txt", "base\n");
    let base = repo.commit("base");
    repo.git(&["switch", "-c", "change"]);
    repo.write("source.txt", "branch edit\n");
    let head = repo.commit("branch edit");
    repo.git(&["switch", "main"]);
    repo.write("source.txt", "trunk edit\n");
    let trunk = repo.commit("trunk edit");
    let mirror = repo.mirror();
    for (context, reason) in [
        (
            RefreshContext {
                near_landing: false,
                incident_open: false,
            },
            RefreshAvoided::NotNearLanding,
        ),
        (
            RefreshContext {
                near_landing: true,
                incident_open: true,
            },
            RefreshAvoided::IncidentOpen,
        ),
    ] {
        assert!(
            matches!(mirror.prepare_refresh(&trunk, &head, context, &[]).unwrap(),
            RefreshPreparation::Avoided(found) if found == reason)
        );
    }
    assert!(matches!(
        mirror.prepare_refresh(&base, &head, NEAR, &[]).unwrap(),
        RefreshPreparation::Avoided(RefreshAvoided::CleanTextMerge)
    ));
    let RefreshPreparation::Agent(packet) =
        mirror.prepare_refresh(&trunk, &head, NEAR, &[]).unwrap()
    else {
        panic!("expected source conflict packet");
    };
    assert!(packet.do_not_push);
    assert_eq!(packet.trunk, trunk);
    assert_eq!(packet.head, head);
    assert_eq!(packet.untrusted_conflict_paths, ["source.txt"]);
    assert!(!packet.paths_truncated);
    assert!(
        mirror
            .prepare_refresh(&trunk, "missing-commit", NEAR, &[])
            .is_err()
    );
}

#[test]
fn refresh_packet_preserves_unicode_conflict_paths() {
    let repo = Repo::new();
    let path = "café.rs";
    repo.write(path, "base\n");
    repo.commit("base");
    repo.git(&["switch", "-c", "change"]);
    repo.write(path, "branch\n");
    let head = repo.commit("change");
    repo.git(&["switch", "main"]);
    repo.write(path, "trunk\n");
    let trunk = repo.commit("trunk");

    let RefreshPreparation::Agent(packet) = repo
        .mirror()
        .prepare_refresh(&trunk, &head, NEAR, &[])
        .unwrap()
    else {
        panic!("expected source conflict packet");
    };
    assert_eq!(packet.untrusted_conflict_paths, [path]);
}

#[test]
fn baseline_only_conflict_merges_the_same_large_file_in_either_order() {
    let repo = Repo::new();
    let base_text = large_file();
    let lines = base_text.lines().count();
    repo.write("large.txt", &base_text);
    repo.write("check.py", CHECK);
    repo.config(BASELINE, "add_differences", Some("file_size_ratchet"), None);
    repo.baseline(lines);
    let trunk = repo.commit("trunk");

    repo.git(&["switch", "-c", "left"]);
    repo.write(
        "large.txt",
        format!("left added 1\nleft added 2\n{base_text}"),
    );
    repo.baseline(lines + 2);
    let left = repo.commit("left");
    repo.git(&["switch", "-c", "right", "main"]);
    repo.write("large.txt", format!("{base_text}right added\n"));
    repo.baseline(lines + 1);
    let right = repo.commit("right");

    let mirror = repo.mirror();
    let trial = mirror.trial_merge(&left, &right).unwrap();
    assert!(!trial.clean);
    assert_eq!(trial.conflict_paths, [BASELINE]);
    let before = mirror_refs(&mirror);
    let forward = mirror
        .resolve_derived_files("main", &["left", "right"])
        .unwrap()
        .unwrap();
    let reverse = mirror
        .resolve_derived_files("main", &["right", "left"])
        .unwrap()
        .unwrap();
    assert_eq!(forward, reverse);
    assert_eq!(forward.trunk, trunk);
    assert_eq!(forward.paths, [BASELINE]);
    assert!(String::from_utf8_lossy(&forward.patch).contains("\"large.txt\": 1003"));
    assert_eq!(before, mirror_refs(&mirror));
    assert_eq!(mirror.worktrees_dir().read_dir().unwrap().count(), 0);
    assert_eq!(mirror.scratch_dir().read_dir().unwrap().count(), 0);
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), right);
    assert_eq!(repo.git(&["status", "--porcelain"]), "");

    repo.apply(&forward);
    assert_eq!(
        fs::read_to_string(repo.source.join("large.txt")).unwrap(),
        format!("left added 1\nleft added 2\n{base_text}right added\n")
    );
    let baseline: Value =
        serde_json::from_slice(&fs::read(repo.source.join(BASELINE)).unwrap()).unwrap();
    assert_eq!(baseline["allowlist"]["large.txt"], lines + 3);
    repo.run_python(&["check.py", ".", BASELINE]);
}

#[test]
fn a_clean_merge_cannot_drop_identical_count_edits() {
    let repo = Repo::new();
    let text = large_file();
    repo.write("large.txt", &text);
    repo.write("check.py", CHECK);
    repo.config(BASELINE, "add_differences", Some("file_size_ratchet"), None);
    repo.baseline(1000);
    repo.commit("trunk");
    repo.git(&["switch", "-c", "left"]);
    repo.write("large.txt", format!("left\n{text}"));
    repo.baseline(1001);
    let left = repo.commit("left");
    repo.git(&["switch", "-c", "right", "main"]);
    repo.write("large.txt", format!("{text}right\n"));
    repo.baseline(1001);
    let right = repo.commit("right");

    let mirror = repo.mirror();
    assert!(mirror.trial_merge(&left, &right).unwrap().clean);
    let patch = mirror
        .resolve_derived_files("main", &["left", "right"])
        .unwrap()
        .unwrap();
    repo.apply(&patch);
    repo.run_python(&["check.py", ".", BASELINE]);
    assert!(String::from_utf8_lossy(&patch.patch).contains("\"large.txt\": 1002"));
}

#[test]
fn stacked_heads_count_the_shared_edits_once() {
    let repo = Repo::new();
    let text = large_file();
    repo.write("large.txt", &text);
    repo.write("check.py", CHECK);
    repo.config(BASELINE, "add_differences", Some("file_size_ratchet"), None);
    repo.baseline(1000);
    repo.commit("trunk");
    repo.git(&["switch", "-c", "parent"]);
    repo.write("large.txt", format!("{text}parent\n"));
    repo.baseline(1001);
    repo.commit("parent");
    repo.git(&["switch", "-c", "child"]);
    repo.write("large.txt", format!("{text}parent\nchild\n"));
    repo.baseline(1002);
    repo.commit("child");

    let patch = repo
        .mirror()
        .resolve_derived_files("main", &["child", "parent"])
        .unwrap()
        .unwrap();
    repo.apply(&patch);
    assert_eq!(
        fs::read_to_string(repo.source.join("large.txt")).unwrap(),
        format!("{text}parent\nchild\n")
    );
    repo.run_python(&["check.py", ".", BASELINE]);
}

#[test]
fn ratchet_rendering_omits_zero_allowances() {
    let repo = Repo::new();
    repo.write("large.txt", large_file());
    repo.write("small.txt", "small\n");
    repo.write("check.py", CHECK);
    repo.config(BASELINE, "add_differences", Some("file_size_ratchet"), None);
    repo.write(
        BASELINE,
        r#"{"max_lines":800,"allowlist":{"large.txt":1000,"small.txt":900}}"#,
    );
    repo.commit("trunk");
    repo.git(&["switch", "-c", "change"]);
    repo.write(
        BASELINE,
        r#"{"max_lines":800,"allowlist":{"large.txt":1000,"small.txt":0}}"#,
    );
    repo.commit("change");

    let patch = repo
        .mirror()
        .resolve_derived_files("main", &["change"])
        .unwrap()
        .unwrap();
    repo.apply(&patch);
    let after: Value =
        serde_json::from_slice(&fs::read(repo.source.join(BASELINE)).unwrap()).unwrap();
    assert_eq!(after["allowlist"], json!({"large.txt": 1000}));
}

#[test]
fn generator_and_check_use_trusted_trunk_not_the_candidate() {
    let repo = Repo::new();
    repo.write("counts.json", r#"{"total": 1}"#);
    repo.write("data.txt", "first\n");
    repo.write(
        "generate.py",
        r#"
import json, pathlib, sys
tree = pathlib.Path(sys.argv[1])
print(json.dumps({"total": len((tree / "data.txt").read_text().splitlines())}))
"#,
    );
    repo.write(
        "check.py",
        r#"
import json, pathlib, sys
tree = pathlib.Path(sys.argv[1])
assert json.loads((tree / sys.argv[2]).read_text()) == {"total": 2}
assert "candidate script" in (tree / "generate.py").read_text()
"#,
    );
    repo.config("counts.json", "regenerate", None, Some("generate.py"));
    repo.commit("trunk");
    repo.git(&["switch", "-c", "change"]);
    repo.write("data.txt", "first\nsecond\n");
    repo.write("counts.json", r#"{"total": 3}"#);
    repo.write("generate.py", "raise RuntimeError('candidate script')\n");
    repo.write("check.py", "raise RuntimeError('candidate check')\n");
    repo.write(CONFIG, r#"{"derived_files": []}"#);
    repo.commit("change");

    let mirror = repo.mirror();
    let resolution = mirror
        .resolve_derived_files("main", &["change"])
        .unwrap()
        .unwrap();
    repo.apply(&resolution);
    let result: Value =
        serde_json::from_slice(&fs::read(repo.source.join("counts.json")).unwrap()).unwrap();
    assert_eq!(result, json!({"total": 2}));
}

#[test]
fn source_only_edit_regenerates_within_the_existing_budget() {
    let repo = Repo::new();
    repo.write("counts.json", r#"{"total": 2}"#);
    repo.write("data.txt", "first\nsecond\n");
    repo.write(
        "generate.py",
        r#"
import json, pathlib, sys
data = pathlib.Path(sys.argv[1]) / "data.txt"
print(json.dumps({"total": len(data.read_text().splitlines())}))
"#,
    );
    repo.write(
        "check.py",
        r#"
import json, pathlib, sys
tree = pathlib.Path(sys.argv[1])
assert json.loads((tree / sys.argv[2]).read_text()) == {"total": 1}
"#,
    );
    repo.config("counts.json", "regenerate", None, Some("generate.py"));
    repo.commit("trunk");
    repo.git(&["switch", "-c", "change"]);
    repo.write("data.txt", "first\n");
    repo.commit("change");

    let patch = repo
        .mirror()
        .resolve_derived_files("main", &["change"])
        .unwrap()
        .unwrap();
    repo.apply(&patch);
    let result: Value =
        serde_json::from_slice(&fs::read(repo.source.join("counts.json")).unwrap()).unwrap();
    assert_eq!(result, json!({"total": 1}));
}

#[test]
fn regeneration_refuses_caps_beyond_the_changes() {
    let repo = Repo::new();
    repo.write("counts.json", r#"{"total": 1}"#);
    repo.write("check.py", "pass\n");
    repo.write("generate.py", r#"print('{"total": 3, "new": 1}')"#);
    repo.config("counts.json", "regenerate", None, Some("generate.py"));
    repo.commit("trunk");
    repo.git(&["switch", "-c", "change"]);
    repo.write("counts.json", r#"{"total": 2}"#);
    repo.commit("change");

    let mirror = repo.mirror();
    let error = mirror
        .resolve_derived_files("main", &["change"])
        .unwrap_err();
    let DerivedMergeError::Refused { path, violations } = error else {
        panic!("{error:?}")
    };
    assert_eq!(path, "counts.json");
    assert_eq!(
        violations,
        [
            LooserCap {
                key: vec!["new".into()],
                allowed: 0,
                proposed: 1
            },
            LooserCap {
                key: vec!["total".into()],
                allowed: 2,
                proposed: 3
            },
        ]
    );
    assert_eq!(mirror.worktrees_dir().read_dir().unwrap().count(), 0);
    assert_eq!(mirror.scratch_dir().read_dir().unwrap().count(), 0);
}

#[test]
fn configuration_cannot_select_a_generator_from_the_candidate() {
    let repo = Repo::new();
    repo.write("counts.json", r#"{"total": 1}"#);
    repo.write(
        CONFIG,
        serde_json::to_vec(&json!({"derived_files": [{
            "path": "counts.json",
            "rule": "regenerate",
            "check": [python(), "{tool}/check.py", "{tree}"],
            "generate": [python(), "{tree}/generate.py"],
        }]}))
        .unwrap(),
    );
    repo.commit("trunk");
    repo.git(&["switch", "-c", "change"]);
    repo.write("counts.json", r#"{"total": 2}"#);
    repo.commit("change");
    assert!(matches!(
        repo.mirror().resolve_derived_files("main", &["change"]),
        Err(DerivedMergeError::InvalidConfig(detail)) if detail.contains("script from trusted trunk")
    ));
}

#[test]
fn an_additive_result_must_pass_its_check_and_cannot_be_rewritten_by_it() {
    for (script, mutated) in [
        ("raise SystemExit('ratchet mismatch')\n", false),
        (
            "import pathlib, sys\n(pathlib.Path(sys.argv[1]) / sys.argv[2]).write_text('{\"total\": 999}')\n",
            true,
        ),
    ] {
        let repo = Repo::new();
        repo.write("counts.json", r#"{"total": 1}"#);
        repo.write("check.py", script);
        repo.config("counts.json", "add_differences", None, None);
        repo.commit("trunk");
        repo.git(&["switch", "-c", "change"]);
        repo.write("counts.json", r#"{"total": 2}"#);
        repo.commit("change");

        let mirror = repo.mirror();
        let error = mirror
            .resolve_derived_files("main", &["change"])
            .unwrap_err();
        if mutated {
            assert!(
                matches!(error, DerivedMergeError::UnsafeCandidate { detail } if detail.contains("modified the candidate"))
            );
        } else {
            assert!(
                matches!(error, DerivedMergeError::CheckFailed { detail, .. } if detail.contains("ratchet mismatch"))
            );
        }
    }
}

#[test]
fn unconfigured_conflict_is_refused_even_if_a_change_adds_a_rule_for_it() {
    let repo = Repo::new();
    repo.write("source.txt", "original\n");
    repo.write("check.py", "raise RuntimeError('must not run')\n");
    repo.write("counts.json", r#"{"total": 1}"#);
    repo.config("counts.json", "add_differences", None, None);
    repo.commit("trunk");
    repo.git(&["switch", "-c", "left"]);
    repo.write("source.txt", "left\n");
    repo.write("counts.json", r#"{"total": 2}"#);
    repo.commit("left");
    repo.git(&["switch", "-c", "right", "main"]);
    repo.write("source.txt", "right\n");
    repo.write("counts.json", r#"{"total": 3}"#);
    repo.config("source.txt", "regenerate", None, Some("check.py"));
    repo.commit("right");

    let mirror = repo.mirror();
    assert!(matches!(
        mirror.resolve_derived_files("main", &["left", "right"]),
        Err(DerivedMergeError::UnconfiguredConflict { path }) if path == "source.txt"
    ));
    assert_eq!(mirror.worktrees_dir().read_dir().unwrap().count(), 0);
}

#[test]
fn resolving_an_executable_derived_file_preserves_its_mode() {
    let repo = Repo::new();
    repo.write("counts.json", r#"{"total": 1}"#);
    repo.write("check.py", "pass\n");
    repo.config("counts.json", "add_differences", None, None);
    repo.git(&["config", "core.filemode", "false"]);
    repo.git(&["add", "--all"]);
    repo.git(&["update-index", "--chmod=+x", "counts.json"]);
    repo.git(&["commit", "-m", "trunk"]);
    repo.git(&["switch", "-c", "change"]);
    repo.write("counts.json", r#"{"total": 2}"#);
    repo.commit("change");
    assert!(
        repo.git(&["ls-tree", "HEAD", "counts.json"])
            .starts_with("100755 ")
    );

    let patch = repo
        .mirror()
        .resolve_derived_files("main", &["change"])
        .unwrap()
        .unwrap();
    let diff = String::from_utf8_lossy(&patch.patch);
    assert!(
        diff.lines()
            .any(|line| line.starts_with("index ") && line.ends_with(" 100755")),
        "{diff}"
    );
    assert!(!diff.contains("new mode"));
    repo.apply(&patch);
}

#[test]
fn formatting_only_resolution_offers_no_empty_patch() {
    let repo = Repo::new();
    repo.write("counts.json", "{\n  \"total\": 1\n}\n");
    repo.write("check.py", "pass\n");
    repo.config("counts.json", "add_differences", None, None);
    repo.commit("trunk");
    repo.git(&["switch", "-c", "change"]);
    repo.write("counts.json", r#"{"total":1}"#);
    repo.commit("change");
    assert_eq!(
        repo.mirror()
            .resolve_derived_files("main", &["change"])
            .unwrap(),
        None
    );
}

#[test]
fn no_derived_edits_need_no_proposal() {
    let repo = Repo::new();
    repo.write("counts.json", r#"{"total": 1}"#);
    repo.config("counts.json", "add_differences", None, None);
    repo.commit("trunk");
    repo.git(&["switch", "-c", "change"]);
    repo.write("new.txt", "unrelated\n");
    repo.commit("change");
    let mirror = repo.mirror();

    assert_eq!(mirror.resolve_derived_files("main", &[]).unwrap(), None);
    assert_eq!(
        mirror.resolve_derived_files("main", &["main"]).unwrap(),
        None
    );
    assert_eq!(
        mirror.resolve_derived_files("main", &["change"]).unwrap(),
        None
    );
}

#[test]
fn duplicate_nested_caps_are_not_silently_discarded() {
    let repo = Repo::new();
    repo.write("large.txt", large_file());
    repo.write("check.py", CHECK);
    repo.config(BASELINE, "add_differences", Some("file_size_ratchet"), None);
    repo.baseline(1000);
    repo.commit("trunk");
    repo.git(&["switch", "-c", "change"]);
    repo.write(
        BASELINE,
        r#"{"max_lines":800,"allowlist":{"large.txt":1100,"large.txt":1000}}"#,
    );
    repo.commit("change");
    let mirror = repo.mirror();
    assert!(matches!(
        mirror.resolve_derived_files("main", &["change"]),
        Err(DerivedMergeError::InvalidTable { detail, .. }) if detail.contains("duplicate")
    ));
}

#[test]
fn ratchet_rendering_prunes_stale_caps_at_or_below_max_lines_and_keeps_inline_tests() {
    let repo = Repo::new();
    let lines_850: String = (0..850).map(|n| format!("line {n}\n")).collect();
    let lines_810: String = (0..810).map(|n| format!("line {n}\n")).collect();
    let lines_780: String = (0..780).map(|n| format!("line {n}\n")).collect();
    let lines_800: String = (0..800).map(|n| format!("line {n}\n")).collect();
    repo.write("legacy.txt", &lines_850);
    repo.write("legacy_test.txt", &lines_810);
    repo.write(
        "check.py",
        r#"
import json, pathlib, sys
tree = pathlib.Path(sys.argv[1])
data = json.loads((tree / sys.argv[2]).read_text())
assert data["max_lines"] == 800, data
assert data["allowlist"] == {}, data
assert data["test_allowlist"] == {}, data
assert data["inline_test_allowlist"] == {"inline.txt": 25}, data
"#,
    );
    repo.config(BASELINE, "add_differences", Some("file_size_ratchet"), None);
    repo.write(
        BASELINE,
        r#"{
  "max_lines": 800,
  "allowlist": {
    "legacy.txt": 850
  },
  "test_allowlist": {
    "legacy_test.txt": 810
  },
  "inline_test_allowlist": {
    "inline.txt": 25
  }
}
"#,
    );
    repo.commit("trunk");

    // Left PR trims 40 lines from legacy.txt (850 -> 810) and 10 from legacy_test.txt (810 -> 800).
    repo.git(&["switch", "-c", "left"]);
    let lines_810_left: String = (40..850).map(|n| format!("line {n}\n")).collect();
    repo.write("legacy.txt", &lines_810_left);
    repo.write("legacy_test.txt", &lines_800);
    repo.write(
        BASELINE,
        r#"{
  "max_lines": 800,
  "allowlist": {
    "legacy.txt": 810
  },
  "test_allowlist": {},
  "inline_test_allowlist": {
    "inline.txt": 25
  }
}
"#,
    );
    repo.commit("left");

    // Right PR trims 30 lines from the end of legacy.txt (850 -> 820).
    // Combined: 850 - 40 - 30 = 780 <= 800, so legacy.txt must be pruned.
    repo.git(&["switch", "-c", "right", "main"]);
    let lines_820_right: String = (0..820).map(|n| format!("line {n}\n")).collect();
    repo.write("legacy.txt", &lines_820_right);
    repo.write(
        BASELINE,
        r#"{
  "max_lines": 800,
  "allowlist": {
    "legacy.txt": 820
  },
  "test_allowlist": {
    "legacy_test.txt": 810
  },
  "inline_test_allowlist": {
    "inline.txt": 25
  }
}
"#,
    );
    repo.commit("right");

    let patch = repo
        .mirror()
        .resolve_derived_files("main", &["left", "right"])
        .unwrap()
        .unwrap();
    repo.apply(&patch);
    assert_eq!(
        fs::read_to_string(repo.source.join("legacy.txt"))
            .unwrap()
            .lines()
            .count(),
        lines_780.lines().count()
    );
    let after: Value =
        serde_json::from_slice(&fs::read(repo.source.join(BASELINE)).unwrap()).unwrap();
    assert_eq!(
        after,
        json!({
            "max_lines": 800,
            "allowlist": {},
            "test_allowlist": {},
            "inline_test_allowlist": {
                "inline.txt": 25
            }
        })
    );
}

#[test]
fn opaque_in_place_regenerator_rebuilds_nested_json_and_toml_files() {
    let repo = Repo::new();
    repo.write("src.txt", "alpha\n");
    repo.write(
        "scripts/visibility-ratchet-baseline.json",
        r#"{"schema": 1, "entries": {"alpha": {"pub_items": 1}}}"#,
    );
    repo.write(
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"alpha\"\n",
    );
    repo.write(
        "gen_json.py",
        r#"
import json, pathlib, sys
tree = pathlib.Path(sys.argv[1])
names = [line.strip() for line in (tree / "src.txt").read_text().splitlines() if line.strip()]
payload = {"schema": 1, "entries": {n: {"pub_items": len(n)} for n in names}}
(tree / "scripts/visibility-ratchet-baseline.json").write_text(json.dumps(payload, indent=2) + "\n")
print("Wrote visibility baseline in-place")
"#,
    );
    repo.write(
        "check_json.py",
        r#"
import json, pathlib, sys
tree = pathlib.Path(sys.argv[1])
names = [line.strip() for line in (tree / "src.txt").read_text().splitlines() if line.strip()]
expected = {"schema": 1, "entries": {n: {"pub_items": len(n)} for n in names}}
actual = json.loads((tree / "scripts/visibility-ratchet-baseline.json").read_text())
assert actual == expected, (actual, expected)
"#,
    );
    repo.write(
        "gen_toml.py",
        r#"
import pathlib, sys
tree = pathlib.Path(sys.argv[1])
names = [line.strip() for line in (tree / "src.txt").read_text().splitlines() if line.strip()]
blocks = ["version = 4"] + [f'[[package]]\nname = "{n}"' for n in names]
(tree / "Cargo.lock").write_text("\n\n".join(blocks) + "\n")
print("Updated Cargo.lock in-place")
"#,
    );
    repo.write(
        "check_toml.py",
        r#"
import pathlib, sys
tree = pathlib.Path(sys.argv[1])
names = [line.strip() for line in (tree / "src.txt").read_text().splitlines() if line.strip()]
text = (tree / "Cargo.lock").read_text()
for n in names:
    assert f'name = "{n}"' in text, text
"#,
    );
    repo.write(
        CONFIG,
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "derived_files": [
                {
                    "path": "scripts/visibility-ratchet-baseline.json",
                    "rule": "regenerate",
                    "format": "opaque",
                    "output": "in_place",
                    "generate": [python(), "{tool}/gen_json.py", "{tree}"],
                    "check": [python(), "{tool}/check_json.py", "{tree}"]
                },
                {
                    "path": "Cargo.lock",
                    "rule": "regenerate",
                    "format": "opaque",
                    "output": "in_place",
                    "generate": [python(), "{tool}/gen_toml.py", "{tree}"],
                    "check": [python(), "{tool}/check_toml.py", "{tree}"]
                }
            ]
        }))
        .unwrap(),
    );
    repo.commit("trunk");

    repo.git(&["switch", "-c", "change"]);
    repo.write("src.txt", "alpha\nbeta\n");
    repo.commit("change");

    let patch = repo
        .mirror()
        .resolve_derived_files("main", &["change"])
        .unwrap()
        .unwrap();
    repo.apply(&patch);

    let json_after: Value = serde_json::from_slice(
        &fs::read(repo.source.join("scripts/visibility-ratchet-baseline.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        json_after,
        json!({
            "schema": 1,
            "entries": {
                "alpha": {"pub_items": 5},
                "beta": {"pub_items": 4}
            }
        })
    );
    let lock_after = fs::read_to_string(repo.source.join("Cargo.lock")).unwrap();
    assert!(lock_after.contains("name = \"alpha\""));
    assert!(lock_after.contains("name = \"beta\""));
}

#[test]
fn in_place_regenerator_rejects_out_of_target_writes_with_unsafe_candidate() {
    let cases = [
        (
            "modified_other_tracked",
            r#"
import pathlib, sys
tree = pathlib.Path(sys.argv[1])
(tree / "derived.toml").write_text("v = 2\n")
(tree / "other.txt").write_text("tampered\n")
"#,
        ),
        (
            "deleted_other_tracked",
            r#"
import pathlib, sys
tree = pathlib.Path(sys.argv[1])
(tree / "derived.toml").write_text("v = 2\n")
(tree / "other.txt").unlink()
"#,
        ),
        (
            "created_untracked",
            r#"
import pathlib, sys
tree = pathlib.Path(sys.argv[1])
(tree / "derived.toml").write_text("v = 2\n")
(tree / "stray.tmp").write_text("untracked\n")
"#,
        ),
        (
            "deleted_target",
            r#"
import pathlib, sys
tree = pathlib.Path(sys.argv[1])
(tree / "derived.toml").unlink()
"#,
        ),
    ];

    for (label, script) in cases {
        let repo = Repo::new();
        repo.write("other.txt", "clean\n");
        repo.write("derived.toml", "v = 1\n");
        repo.write("gen.py", script);
        repo.write("check.py", "pass\n");
        repo.write(
            CONFIG,
            serde_json::to_vec(&json!({
                "derived_files": [{
                    "path": "derived.toml",
                    "rule": "regenerate",
                    "format": "opaque",
                    "output": "in_place",
                    "generate": [python(), "{tool}/gen.py", "{tree}"],
                    "check": [python(), "{tool}/check.py", "{tree}"]
                }]
            }))
            .unwrap(),
        );
        repo.commit("trunk");
        repo.git(&["switch", "-c", "change"]);
        repo.write("other.txt", "clean-updated\n");
        repo.commit("change");

        let err = repo
            .mirror()
            .resolve_derived_files("main", &["change"])
            .unwrap_err();
        assert!(
            matches!(err, DerivedMergeError::UnsafeCandidate { .. }),
            "case `{label}` expected UnsafeCandidate, got {err:?}"
        );
    }
}

#[test]
fn numeric_in_place_regenerator_still_enforces_cap_budget() {
    let repo = Repo::new();
    repo.write("counts.json", r#"{"total": 1}"#);
    repo.write("check.py", "pass\n");
    repo.write(
        "gen.py",
        r#"
import pathlib, sys
tree = pathlib.Path(sys.argv[1])
(tree / "counts.json").write_text('{"total": 5}\n')
"#,
    );
    repo.write(
        CONFIG,
        serde_json::to_vec(&json!({
            "derived_files": [{
                "path": "counts.json",
                "rule": "regenerate",
                "output": "in_place",
                "generate": [python(), "{tool}/gen.py", "{tree}"],
                "check": [python(), "{tool}/check.py", "{tree}"]
            }]
        }))
        .unwrap(),
    );
    repo.commit("trunk");
    repo.git(&["switch", "-c", "change"]);
    repo.write("counts.json", r#"{"total": 2}"#);
    repo.commit("change");

    let err = repo
        .mirror()
        .resolve_derived_files("main", &["change"])
        .unwrap_err();
    assert!(
        matches!(err, DerivedMergeError::Refused { ref path, .. } if path == "counts.json"),
        "expected Refused, got {err:?}"
    );
}

fn large_file() -> String {
    (0..1000).map(|n| format!("line {n}\n")).collect()
}

fn python() -> &'static str {
    if cfg!(windows) { "python" } else { "python3" }
}

struct Repo {
    root: PathBuf,
    source: PathBuf,
}

impl Repo {
    fn new() -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("supremal-derived-{}-{id}", std::process::id()));
        let source = root.join("source");
        fs::create_dir_all(&source).unwrap();
        let repo = Self { root, source };
        repo.git(&["init", "-b", "main"]);
        repo.git(&["config", "user.name", "Test"]);
        repo.git(&["config", "user.email", "test@example.invalid"]);
        repo.git(&["config", "core.autocrlf", "false"]);
        repo
    }

    fn config(&self, path: &str, rule: &str, format: Option<&str>, generator: Option<&str>) {
        let mut file = json!({
            "path": path,
            "rule": rule,
            "check": [python(), "{tool}/check.py", "{tree}", "{path}"],
        });
        if let Some(format) = format {
            file["format"] = json!(format);
        }
        if let Some(generator) = generator {
            file["generate"] = json!([python(), format!("{{tool}}/{generator}"), "{tree}"]);
        }
        self.write(
            CONFIG,
            serde_json::to_vec(&json!({"derived_files": [file]})).unwrap(),
        );
    }

    fn baseline(&self, lines: usize) {
        self.write(BASELINE, format!(
            "{{\n  \"max_lines\": 800,\n  \"allowlist\": {{\n    \"large.txt\": {lines}\n  }},\n  \"test_allowlist\": {{}},\n  \"inline_test_allowlist\": {{}}\n}}\n"
        ));
    }

    fn write(&self, path: &str, contents: impl AsRef<[u8]>) {
        let path = self.source.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn git(&self, args: &[&str]) -> String {
        command(&self.source, "git", args)
    }

    fn run_python(&self, args: &[&str]) {
        command(&self.source, python(), args);
    }

    fn commit(&self, message: &str) -> String {
        self.git(&["add", "--all"]);
        self.git(&["commit", "-m", message]);
        self.git(&["rev-parse", "HEAD"])
    }

    fn mirror(&self) -> ManagedMirror {
        ManagedMirror::ensure_from_local(self.root.join("data"), "repo", &self.source).unwrap()
    }

    fn apply(&self, patch: &DerivedPatch) {
        self.git(&["switch", "main"]);
        let path = self.root.join("offer.patch");
        fs::write(&path, &patch.patch).unwrap();
        self.git(&["apply", "--", path.to_str().unwrap()]);
        assert_eq!(self.git(&["rev-parse", "HEAD"]), patch.trunk);
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn mirror_refs(mirror: &ManagedMirror) -> String {
    command(mirror.mirror_dir(), "git", &["show-ref"])
}

fn command(dir: &Path, executable: &str, args: &[&str]) -> String {
    let output = Command::new(executable)
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{executable} {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}
