use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use forge_core::batch_rehearsal::CandidateCheckSpec;
use forge_core::check_class::CheckClass;
use forge_core::derived::LooserCap;
use forge_core::refresh::{RefreshAvoided, RefreshContext};
use forge_git::derived::{DerivedMergeError, DerivedPatch, DerivedToolPolicy};
use forge_git::refresh::RefreshPreparation;
use forge_git::sandbox::{SandboxConfig, SandboxLimits, SandboxRuntime};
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
fn generator_and_check_use_trusted_trunk_config_not_the_candidate() {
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
"#,
    );
    repo.config("counts.json", "regenerate", None, Some("generate.py"));
    repo.commit("trunk");
    repo.git(&["switch", "-c", "change"]);
    repo.write("data.txt", "first\nsecond\n");
    repo.write("counts.json", r#"{"total": 3}"#);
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
fn candidate_modifying_configured_tool_paths_is_refused() {
    for edited_tool in ["generate.py", "check.py"] {
        let repo = Repo::new();
        let marker = repo.root.join(format!("ran-{edited_tool}"));
        let write_marker = format!(
            "import pathlib\npathlib.Path({:?}).write_text('ran')\nprint('{{\"total\": 2}}')\n",
            marker.to_string_lossy()
        );
        repo.write("counts.json", r#"{"total": 1}"#);
        repo.write("data.txt", "first\n");
        repo.write("generate.py", &write_marker);
        repo.write("check.py", &write_marker);
        repo.config("counts.json", "regenerate", None, Some("generate.py"));
        repo.commit("trunk");
        repo.git(&["switch", "-c", "change"]);
        repo.write("data.txt", "first\nsecond\n");
        repo.write("counts.json", r#"{"total": 2}"#);
        repo.write(edited_tool, "raise RuntimeError('candidate tool edit')\n");
        repo.commit("change");

        let mirror = repo.mirror();
        let error = mirror
            .resolve_derived_files("main", &["change"])
            .unwrap_err();
        assert!(
            matches!(error, DerivedMergeError::UnsafeCandidate { detail } if detail.contains(edited_tool)),
            "expected UnsafeCandidate mentioning {edited_tool}"
        );
        assert!(
            !marker.exists(),
            "tool must not execute when candidate edits {edited_tool}"
        );
    }
}

#[test]
fn materialized_trees_have_no_git_metadata_and_host_fallback_disables_git_hooks() {
    let repo = Repo::new();
    repo.write("counts.json", r#"{"total": 1}"#);
    repo.write(
        "check.py",
        r#"
import os, pathlib, sys
tool = pathlib.Path.cwd()
tree = pathlib.Path(sys.argv[1])
assert not (tool / ".git").exists() and not (tool / ".git").is_symlink(), "trusted has .git"
assert not (tree / ".git").exists() and not (tree / ".git").is_symlink(), "candidate has .git"
count = int(os.environ.get("GIT_CONFIG_COUNT", "0"))
overrides = {
    os.environ[f"GIT_CONFIG_KEY_{i}"]: os.environ[f"GIT_CONFIG_VALUE_{i}"]
    for i in range(count)
}
assert "core.hooksPath" in overrides, overrides
assert overrides.get("core.fsmonitor") == "false", overrides
assert overrides.get("filter.lfs.clean") == "", overrides
assert overrides.get("filter.lfs.smudge") == "", overrides
assert overrides.get("filter.lfs.process") == "", overrides
assert os.environ.get("GIT_ATTR_NOSYSTEM") == "1"
assert "GIT_ATTR_SOURCE" not in os.environ
"#,
    );
    repo.config("counts.json", "add_differences", None, None);
    repo.commit("trunk");
    repo.git(&["switch", "-c", "change"]);
    repo.write("counts.json", r#"{"total": 2}"#);
    repo.commit("change");

    let mirror = repo.mirror();
    let patch = mirror
        .resolve_derived_files("main", &["change"])
        .unwrap()
        .unwrap();
    assert_eq!(patch.paths, ["counts.json"]);
    assert_eq!(mirror.worktrees_dir().read_dir().unwrap().count(), 0);
    assert_eq!(mirror.scratch_dir().read_dir().unwrap().count(), 0);
}

#[test]
fn mutation_of_trusted_tree_by_generator_or_check_is_rejected() {
    // Case 1: check script writes an untracked file into trusted tree (cwd)
    {
        let repo = Repo::new();
        repo.write("counts.json", r#"{"total": 1}"#);
        repo.write(
            "check.py",
            "import pathlib\n(pathlib.Path.cwd() / 'injected.txt').write_text('oops')\n",
        );
        repo.config("counts.json", "add_differences", None, None);
        repo.commit("trunk");
        repo.git(&["switch", "-c", "change"]);
        repo.write("counts.json", r#"{"total": 2}"#);
        repo.commit("change");

        let error = repo
            .mirror()
            .resolve_derived_files("main", &["change"])
            .unwrap_err();
        assert!(
            matches!(error, DerivedMergeError::UnsafeCandidate { detail } if detail.contains("modified the trusted tree")),
            "expected trusted tree mutation error"
        );
    }

    // Case 2: generator modifies an existing file in trusted tree
    {
        let repo = Repo::new();
        repo.write("counts.json", r#"{"total": 1}"#);
        repo.write("data.txt", "first\n");
        repo.write(
            "generate.py",
            "import pathlib\n(pathlib.Path.cwd() / 'data.txt').write_text('tampered')\nprint('{\"total\": 2}')\n",
        );
        repo.write("check.py", "pass\n");
        repo.config("counts.json", "regenerate", None, Some("generate.py"));
        repo.commit("trunk");
        repo.git(&["switch", "-c", "change"]);
        repo.write("data.txt", "first\nsecond\n");
        repo.write("counts.json", r#"{"total": 2}"#);
        repo.commit("change");

        let error = repo
            .mirror()
            .resolve_derived_files("main", &["change"])
            .unwrap_err();
        assert!(
            matches!(error, DerivedMergeError::UnsafeCandidate { detail } if detail.contains("modified the trusted tree")),
            "expected trusted tree mutation error"
        );
    }
}

#[test]
fn sandbox_required_fails_closed_without_executing_on_host() {
    let repo = Repo::new();
    let marker = repo.root.join("host-tool-ran");
    let script = format!(
        "import pathlib\npathlib.Path({:?}).write_text('ran')\nprint('{{\"total\": 2}}')\n",
        marker.to_string_lossy()
    );
    repo.write("counts.json", r#"{"total": 1}"#);
    repo.write("data.txt", "first\n");
    repo.write("generate.py", &script);
    repo.write("check.py", &script);
    repo.config("counts.json", "regenerate", None, Some("generate.py"));
    repo.commit("trunk");
    repo.git(&["switch", "-c", "change"]);
    repo.write("data.txt", "first\nsecond\n");
    repo.write("counts.json", r#"{"total": 2}"#);
    let head = repo.commit("change");
    repo.git(&["switch", "main"]);
    repo.write("counts.json", r#"{"total": 3}"#);
    let trunk = repo.commit("trunk-advance");

    let mirror = repo.mirror();
    let disabled_sandbox = SandboxConfig {
        runtime: SandboxRuntime::Disabled,
        image: String::from("unused"),
        limits: SandboxLimits {
            memory_bytes: 64 * 1024 * 1024,
            disk_bytes: 1024 * 1024,
            processes: 16,
        },
    };

    for policy in [
        DerivedToolPolicy::SandboxRequired(None),
        DerivedToolPolicy::SandboxRequired(Some(disabled_sandbox.clone())),
        DerivedToolPolicy::AllowHostFallback(Some(disabled_sandbox.clone())),
    ] {
        let error = mirror
            .resolve_derived_files_with_policy("main", &["change"], &policy)
            .unwrap_err();
        assert!(
            matches!(error, DerivedMergeError::UnsafeCandidate { .. }),
            "expected UnsafeCandidate for {policy:?}, got {error:?}"
        );
        assert!(
            !marker.exists(),
            "host tool must not run when sandbox is required/configured"
        );
    }

    // Verify prepare_refresh propagates sandbox requirement from checks.
    let mut sandboxed_check = refresh_check(vec![
        "{tool}/check.py".into(),
        "{tree}".into(),
        "counts.json".into(),
    ]);
    sandboxed_check.spec.requires_sandbox = true;
    sandboxed_check.sandbox = Some(disabled_sandbox);
    let refresh_err = mirror
        .prepare_refresh(&trunk, &head, NEAR, &[sandboxed_check])
        .unwrap_err();
    assert!(
        matches!(refresh_err, DerivedMergeError::UnsafeCandidate { .. }),
        "expected prepare_refresh to fail closed with UnsafeCandidate, got {refresh_err:?}"
    );
    assert!(!marker.exists());
}

#[test]
fn merge_tree_pins_gitattributes_to_trusted_trunk() {
    // Trunk marks notes.txt as binary; candidate tries to switch it to merge=union.
    // Because GIT_ATTR_SOURCE is pinned to trunk, merge-tree must still treat notes.txt
    // as binary and refuse the unconfigured conflict.
    let repo = Repo::new();
    repo.write(".gitattributes", "notes.txt binary\n");
    repo.write("notes.txt", "line1\nline2\nline3\n");
    repo.write("counts.json", r#"{"total": 1}"#);
    repo.write("check.py", "pass\n");
    repo.config("counts.json", "add_differences", None, None);
    repo.commit("trunk");

    repo.git(&["switch", "-c", "left"]);
    repo.write(".gitattributes", "notes.txt merge=union\n");
    repo.write("notes.txt", "left\nline2\nline3\n");
    repo.write("counts.json", r#"{"total": 2}"#);
    repo.commit("left");

    repo.git(&["switch", "-c", "right", "main"]);
    repo.write("notes.txt", "line1\nline2\nright\n");
    repo.write("counts.json", r#"{"total": 3}"#);
    repo.commit("right");

    let mirror = repo.mirror();
    let error = mirror
        .resolve_derived_files("main", &["left", "right"])
        .unwrap_err();
    assert!(
        matches!(error, DerivedMergeError::UnconfiguredConflict { ref path } if path == "notes.txt"),
        "expected pinned trunk binary attribute to force UnconfiguredConflict on notes.txt, got {error:?}"
    );

    // Conversely, when trunk specifies merge=union and a candidate deletes .gitattributes,
    // pinning GIT_ATTR_SOURCE to trunk preserves union merge on notes.txt.
    let union_repo = Repo::new();
    union_repo.write(".gitattributes", "notes.txt merge=union\n");
    union_repo.write("notes.txt", "base\n");
    union_repo.write("counts.json", r#"{"total": 1}"#);
    union_repo.write("check.py", "pass\n");
    union_repo.config("counts.json", "add_differences", None, None);
    union_repo.commit("trunk");

    union_repo.git(&["switch", "-c", "left"]);
    union_repo.write(".gitattributes", "notes.txt binary\n");
    union_repo.write("notes.txt", "left\n");
    union_repo.write("counts.json", r#"{"total": 2}"#);
    union_repo.commit("left");

    union_repo.git(&["switch", "-c", "right", "main"]);
    union_repo.write("notes.txt", "right\n");
    union_repo.write("counts.json", r#"{"total": 3}"#);
    union_repo.commit("right");

    let patch = union_repo
        .mirror()
        .resolve_derived_files("main", &["left", "right"])
        .unwrap()
        .unwrap();
    assert_eq!(patch.paths, ["counts.json"]);
    assert!(String::from_utf8_lossy(&patch.patch).contains("\"total\": 4"));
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
