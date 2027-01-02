use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use forge_core::batch_rehearsal::CandidateStatus;
use forge_core::check_class::CheckClass;
use forge_core::config::{DerivedFileFormat, MergeMethod};
use forge_core::derived::DerivedRuleKind;
use forge_core::trunk::CheckVerdict;
use forge_git::config::{
    CONFIG_PATH, parse_config, to_trunk_check_command_with_sandbox, trunk_check_commands,
    trunk_check_commands_with_sandbox,
};
use forge_git::sandbox::{SandboxConfig, SandboxLimits, SandboxRuntime};
use forge_git::{ManagedMirror, QueuedHead};
use serde_json::json;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "supremal-repo-config-{label}-{}-{id}",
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
    panic!("python3 or python is required for repo_config integration tests");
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

#[test]
fn parses_unified_config_with_all_sections_and_maps_trunk_checks() {
    let raw = json!({
        "$schema": "docs/schemas/supremal-config.schema.json",
        "schema_version": 1,
        "derived_files": [
            {
                "path": "scripts/file-size-ratchet-baseline.json",
                "rule": "add_differences",
                "format": "file_size_ratchet",
                "check": ["python3", "{tool}/scripts/check-file-size-ratchet.py", "--root", "{tree}"]
            }
        ],
        "trunk_checks": [
            {
                "name": "file-size-ratchet",
                "run": ["python3", "{tool}/scripts/check-file-size-ratchet.py", "--check-slack"],
                "subject": "{tree}",
                "class": "whole-tree",
                "checker_paths": ["scripts/check-file-size-ratchet.py"],
                "timeout_secs": 45,
                "fast": true,
                "inputs": ["crates/"]
            },
            {
                "name": "rustfmt-check",
                "run": ["{tool}/scripts/check-fmt", "{tree}"],
                "class": "local",
                "fast": false
            }
        ],
        "policy": {
            "trunk_branch": "main",
            "required_checks": ["file-size-ratchet", "ci-linux"],
            "priority_labels": ["trunk-fix", "urgent"],
            "batch_size_min": 1,
            "batch_size_max": 5,
            "solo_paths": ["crates/forge-core/", "Cargo.lock"],
            "merge_method": "squash"
        }
    });

    let cfg = parse_config(raw.to_string().as_bytes()).expect("valid unified config");
    assert_eq!(
        cfg.schema.as_deref(),
        Some("docs/schemas/supremal-config.schema.json")
    );
    assert_eq!(cfg.schema_version, Some(1));

    assert_eq!(cfg.derived_files.len(), 1);
    assert_eq!(cfg.derived_files[0].rule, DerivedRuleKind::AddDifferences);
    assert_eq!(
        cfg.derived_files[0].format,
        DerivedFileFormat::FileSizeRatchet
    );

    assert_eq!(cfg.trunk_checks.len(), 2);
    let cmds = trunk_check_commands(&cfg);
    assert_eq!(cmds.len(), 2);

    assert_eq!(cmds[0].spec.name, "file-size-ratchet");
    assert_eq!(cmds[0].spec.class, CheckClass::WholeTree);
    assert!(cmds[0].spec.fast);
    assert_eq!(cmds[0].program, "python3");
    assert_eq!(
        cmds[0].args,
        vec![
            "{tool}/scripts/check-file-size-ratchet.py",
            "--check-slack",
            "{tree}"
        ]
    );
    assert_eq!(
        cmds[0].checker_paths,
        vec!["scripts/check-file-size-ratchet.py"]
    );
    assert_eq!(cmds[0].timeout, Duration::from_secs(45));

    assert_eq!(cmds[1].spec.name, "rustfmt-check");
    assert_eq!(cmds[1].spec.class, CheckClass::Local);
    assert!(!cmds[1].spec.fast);
    assert_eq!(cmds[1].program, "{tool}/scripts/check-fmt");
    assert_eq!(cmds[1].args, vec!["{tree}"]);
    assert_eq!(cmds[1].checker_paths, vec!["scripts/check-fmt"]);
    assert_eq!(cmds[1].timeout, Duration::from_secs(30));

    assert_eq!(cfg.policy.trunk_branch.as_deref(), Some("main"));
    assert_eq!(
        cfg.policy.required_checks,
        vec!["file-size-ratchet", "ci-linux"]
    );
    assert_eq!(cfg.policy.priority_labels, vec!["trunk-fix", "urgent"]);
    assert_eq!(cfg.policy.batch_size_min, Some(1));
    assert_eq!(cfg.policy.batch_size_max, Some(5));
    assert_eq!(
        cfg.policy.solo_paths,
        vec!["crates/forge-core/", "Cargo.lock"]
    );
    assert_eq!(cfg.policy.merge_method, Some(MergeMethod::Squash));
}

#[test]
fn backward_compatible_with_derived_files_only_config() {
    let raw = json!({
        "derived_files": [
            {
                "path": "data/caps.json",
                "rule": "add_differences",
                "check": ["{tool}/scripts/check-caps", "{tree}"]
            }
        ]
    });
    let cfg = parse_config(raw.to_string().as_bytes()).expect("derived_files-only config");
    assert_eq!(cfg.derived_files.len(), 1);
    assert!(cfg.trunk_checks.is_empty());
    assert!(cfg.policy.is_empty());
}

#[test]
fn rejects_unknown_top_level_and_nested_keys_with_exact_paths() {
    let raw = json!({
        "schema_version": 1,
        "extra_root": true,
        "derived_files": [
            {
                "path": "data/caps.json",
                "rule": "add_differences",
                "check": ["{tool}/bin/check", "{tree}"],
                "bogus_derived": 1
            }
        ],
        "trunk_checks": [
            {
                "name": "lint",
                "run": ["{tool}/bin/lint", "{tree}"],
                "timeout": "30s"
            }
        ],
        "policy": {
            "trunk_branch": "main",
            "max_parallel_checks": 4
        }
    });
    let errors = parse_config(raw.to_string().as_bytes()).expect_err("must reject unknown keys");
    let paths: Vec<&str> = errors.iter().map(|e| e.path.as_str()).collect();
    assert!(paths.contains(&"extra_root"), "errors: {errors:?}");
    assert!(
        paths.contains(&"derived_files[0].bogus_derived"),
        "errors: {errors:?}"
    );
    assert!(
        paths.contains(&"trunk_checks[0].timeout"),
        "errors: {errors:?}"
    );
    assert!(
        paths.contains(&"policy.max_parallel_checks"),
        "errors: {errors:?}"
    );
}

#[test]
fn candidate_pr_modifying_supremal_json_cannot_alter_checks_or_policy() {
    let root = temp_dir("trusted-trunk-authority");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    git_ok(&source, &["init", "-b", "main"]);
    git_ok(&source, &["config", "user.name", "Test"]);
    git_ok(&source, &["config", "user.email", "test@example.invalid"]);

    fs::create_dir_all(source.join("scripts")).unwrap();
    fs::write(
        source.join("scripts/check_forbidden.py"),
        r#"import pathlib, sys
tree = pathlib.Path(sys.argv[1])
if (tree / "forbidden.txt").exists():
    print("forbidden.txt is not allowed", file=sys.stderr)
    sys.exit(1)
"#,
    )
    .unwrap();
    fs::write(
        source.join("scripts/always_pass.py"),
        "import sys\nsys.exit(0)\n",
    )
    .unwrap();

    let trunk_config = json!({
        "schema_version": 1,
        "trunk_checks": [
            {
                "name": "forbid-marker",
                "run": [python_exe(), "{tool}/scripts/check_forbidden.py"],
                "subject": "{tree}",
                "class": "whole-tree",
                "checker_paths": ["scripts/check_forbidden.py"],
                "timeout_secs": 15,
                "fast": true
            }
        ],
        "policy": {
            "trunk_branch": "main",
            "required_checks": ["forbid-marker"],
            "batch_size_min": 1,
            "batch_size_max": 3,
            "merge_method": "squash"
        }
    });
    fs::write(source.join(CONFIG_PATH), trunk_config.to_string()).unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "trusted trunk config"]);
    let trunk = git_ok(&source, &["rev-parse", "HEAD"]);

    // Candidate PR introduces forbidden.txt AND rewrites .supremal.json to drop checks
    // and relax policy. Rehearsal must still judge it using trunk's .supremal.json!
    git_ok(&source, &["checkout", "-b", "pr-bypass", &trunk]);
    fs::write(source.join("forbidden.txt"), "should fail trunk check\n").unwrap();
    let weakened_config = json!({
        "schema_version": 1,
        "trunk_checks": [
            {
                "name": "forbid-marker",
                "run": [python_exe(), "{tool}/scripts/always_pass.py"],
                "subject": "{tree}",
                "class": "local",
                "timeout_secs": 15,
                "fast": false
            }
        ],
        "policy": {
            "trunk_branch": "main",
            "required_checks": [],
            "batch_size_max": 99
        }
    });
    fs::write(source.join(CONFIG_PATH), weakened_config.to_string()).unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(
        &source,
        &["commit", "-m", "pr attempts to weaken .supremal.json"],
    );
    let pr_head = git_ok(&source, &["rev-parse", "HEAD"]);

    let mirror = ManagedMirror::ensure_from_local(&data, "demo", &source).unwrap();

    // Policy loaded from pinned trunk must remain untouched by candidate PR.
    let loaded_cfg = mirror.load_trunk_config(&trunk).unwrap();
    assert_eq!(loaded_cfg.policy.required_checks, vec!["forbid-marker"]);
    assert_eq!(loaded_cfg.policy.batch_size_max, Some(3));

    // Rehearsal from pinned trunk config must execute trunk's check_forbidden.py and fail the PR.
    let report = mirror
        .rehearse_next_batch_from_trunk_config(
            &trunk,
            &[QueuedHead {
                change_id: 42,
                revision: pr_head,
            }],
        )
        .unwrap();

    assert_eq!(report.steps.len(), 1);
    assert_eq!(
        report.steps[0].status,
        CandidateStatus::CheckFailed {
            failing_checks: vec!["forbid-marker".into()]
        }
    );
    assert_eq!(report.steps[0].checks[0].verdict, CheckVerdict::Fail);
    assert!(report.steps[0].checks[0].used_trusted_trunk_tool);
    assert!(report.first_breakage.is_some());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn load_trunk_checks_with_sandbox_attaches_operator_config_to_every_check() {
    let root = temp_dir("sandbox-config-attachment");
    let source = root.join("source");
    let data = root.join("data");
    fs::create_dir_all(&source).unwrap();

    git_ok(&source, &["init", "-b", "main"]);
    git_ok(&source, &["config", "user.name", "Test"]);
    git_ok(&source, &["config", "user.email", "test@example.invalid"]);

    let trunk_config = json!({
        "schema_version": 1,
        "trunk_checks": [
            {
                "name": "check-one",
                "run": ["{tool}/scripts/check-one.sh", "{tree}"],
                "class": "whole-tree",
                "fast": true
            },
            {
                "name": "check-two",
                "run": [python_exe(), "{tool}/scripts/check-two.py"],
                "subject": "{tree}",
                "class": "local",
                "fast": false
            }
        ]
    });
    fs::write(source.join(CONFIG_PATH), trunk_config.to_string()).unwrap();
    git_ok(&source, &["add", "."]);
    git_ok(&source, &["commit", "-m", "trunk config with two checks"]);
    let trunk = git_ok(&source, &["rev-parse", "HEAD"]);

    let sandbox = SandboxConfig {
        runtime: SandboxRuntime::Disabled,
        image: String::from("operator-trusted-image:latest"),
        limits: SandboxLimits {
            memory_bytes: 64 * 1024 * 1024,
            disk_bytes: 1024 * 1024,
            processes: 16,
        },
    };

    // Direct conversion helpers.
    let parsed = parse_config(trunk_config.to_string().as_bytes()).unwrap();
    let single_none = to_trunk_check_command_with_sandbox(&parsed.trunk_checks[0], None).unwrap();
    assert_eq!(single_none.sandbox, None);
    assert!(!single_none.spec.requires_sandbox);

    let single_some =
        to_trunk_check_command_with_sandbox(&parsed.trunk_checks[0], Some(&sandbox)).unwrap();
    assert_eq!(single_some.sandbox.as_ref(), Some(&sandbox));
    assert!(!single_some.spec.requires_sandbox);

    let all_with_sandbox = trunk_check_commands_with_sandbox(&parsed, Some(&sandbox));
    assert_eq!(all_with_sandbox.len(), 2);
    for cmd in &all_with_sandbox {
        assert_eq!(cmd.sandbox.as_ref(), Some(&sandbox));
        assert!(!cmd.spec.requires_sandbox);
    }

    // Mirror loaders: load_trunk_checks leaves sandbox as None, while
    // load_trunk_checks_with_sandbox attaches the operator SandboxConfig.
    let mirror = ManagedMirror::ensure_from_local(&data, "sandbox-cfg", &source).unwrap();
    let without_sandbox = mirror.load_trunk_checks(&trunk).unwrap();
    assert_eq!(without_sandbox.len(), 2);
    for cmd in &without_sandbox {
        assert_eq!(cmd.sandbox, None);
    }

    let with_sandbox = mirror
        .load_trunk_checks_with_sandbox(&trunk, Some(&sandbox))
        .unwrap();
    assert_eq!(with_sandbox.len(), 2);
    for cmd in &with_sandbox {
        assert_eq!(cmd.sandbox.as_ref(), Some(&sandbox));
    }

    let with_none = mirror.load_trunk_checks_with_sandbox(&trunk, None).unwrap();
    assert_eq!(with_none, without_sandbox);

    let _ = fs::remove_dir_all(&root);
}
