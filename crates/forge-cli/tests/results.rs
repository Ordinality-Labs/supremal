use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(root)
        .arg("result")
        .args(args)
        .output()
        .unwrap()
}

fn run_json(root: &Path, args: &[&str], expected: i32) -> Value {
    let mut flags = args.to_vec();
    flags.push("--json");
    let output = run(root, &flags);
    assert_eq!(output.status.code(), Some(expected), "{output:?}");
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema"], "ordinality.forge.v1");
    assert_eq!(value["ok"], expected == 0);
    value["data"].clone()
}

fn write_json(root: &Path, file: &str, value: Value) {
    std::fs::write(root.join(file), value.to_string()).unwrap();
}

fn result_env(tree: &str, verdict: &str, environment: &str, fingerprint: &str) -> Value {
    json!({
        "id": format!("run-{tree}"), "verdict": verdict, "tree": tree,
        "base_commit": "base", "check_name": "lint", "workflow_digest": "workflow",
        "environment": environment, "reporter": "runner", "reporter_trusted": true,
        "inputs": [{"kind": "lockfile", "name": "Cargo.lock", "fingerprint": fingerprint}],
    })
}

fn result(tree: &str, verdict: &str, fingerprint: &str) -> Value {
    result_env(tree, verdict, "linux", fingerprint)
}

#[test]
fn explains_exposes_contradictions_and_only_logs_real_opt_in_reuses() {
    let root = std::env::temp_dir().join(format!("sup-cli-results-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let scope_flags = [
        "--provider",
        "github",
        "--instance",
        "github.com",
        "--repository",
        "owner/repo",
    ];
    let other_scope_flags = [
        "--provider",
        "github",
        "--instance",
        "github.com",
        "--repository",
        "owner/other",
    ];
    let with_scope = |base: &[&'static str]| {
        let mut args = base.to_vec();
        args.extend_from_slice(&scope_flags);
        args
    };
    let with_other_scope = |base: &[&'static str]| {
        let mut args = base.to_vec();
        args.extend_from_slice(&other_scope_flags);
        args
    };
    let input = with_scope(&["explain", "--input", "explain.json"]);
    let input_record = with_scope(&["explain", "--input", "explain.json", "--record"]);
    let declare = with_scope(&["declare-inputs", "--input", "declaration.json"]);
    let policy = with_scope(&["reuse-policy", "--check", "lint"]);
    let write_pair = |recorded, candidate| {
        write_json(
            &root,
            "explain.json",
            json!({
                "result": recorded, "candidate": candidate,
            }),
        );
    };
    let write_candidate = |candidate| {
        write_pair(result("a", "pass", "original"), candidate);
    };

    assert_eq!(
        run_json(&root, &with_scope(&["reuse-log"]), 0)["entries"],
        json!([])
    );
    assert_eq!(run_json(&root, &policy, 0)["enabled"], false);
    write_candidate(result("a", "pass", "original"));
    let exact = run_json(&root, &input, 0);
    assert_eq!(exact["status"], "applies");
    assert_eq!(exact["satisfies_rule"], true);
    assert_eq!(exact["reused_across_trees"], false);
    assert!(!root.join(".supremal").exists());

    // Exact-tree failing verdict applies to the tree but does NOT satisfy the rule.
    write_pair(
        result("a", "fail", "original"),
        result("a", "pass", "original"),
    );
    let exact_fail = run_json(&root, &input, 1);
    assert_eq!(exact_fail["status"], "applies");
    assert_eq!(exact_fail["verdict"], "fail");
    assert_eq!(exact_fail["satisfies_rule"], false);
    assert_eq!(exact_fail["reused_across_trees"], false);
    assert!(!root.join(".supremal").exists());

    write_candidate(json!({}));
    let unknown = run_json(&root, &input, 2);
    assert_eq!(unknown["status"], "cannot-tell");
    assert_eq!(unknown["satisfies_rule"], false);
    assert!(unknown["reasons"].as_array().unwrap().iter().any(|reason| {
        reason["field"]["binding"] == "workflow digest" && reason["candidate_missing"] == true
    }));
    assert!(
        run_json(
            &root,
            &with_scope(&["explain", "--input", "absent.json"]),
            74
        )["error"]
            .is_string()
    );
    run_json(&root, &with_scope(&["reuse-log", "--enable"]), 64);

    let declaration =
        json!({"check_name": "lint", "class": "composable", "lockfiles": ["Cargo.lock"]});
    write_json(
        &root,
        "declaration.json",
        json!({
            "declaration": declaration,
            "history": [result("a", "pass", "original"), result("bad", "fail", "original")],
        }),
    );
    let rejected = run_json(&root, &declare, 1);
    assert_eq!(
        rejected["contradiction"],
        json!({
            "first": {"id": "run-a", "tree": "a", "verdict": "pass"},
            "second": {"id": "run-bad", "tree": "bad", "verdict": "fail"},
        })
    );

    // Single passing tree + cross-environment failure is accepted (no false contradiction),
    // but enabling reuse-policy is rejected until >= 2 distinct passing trees exist.
    write_json(
        &root,
        "declaration.json",
        json!({
            "declaration": declaration,
            "history": [
                result_env("a", "pass", "linux", "original"),
                result_env("mac", "fail", "macos", "original"),
            ],
        }),
    );
    assert_eq!(
        run_json(&root, &declare, 0)["lockfiles"],
        json!(["Cargo.lock"])
    );
    assert!(
        run_json(
            &root,
            &with_scope(&["reuse-policy", "--check", "lint", "--enable"]),
            74
        )["error"]
            .is_string()
    );

    // Two distinct passing trees on Linux + cross-env macOS failure satisfies history proof.
    write_json(
        &root,
        "declaration.json",
        json!({
            "declaration": declaration,
            "history": [
                result_env("a", "pass", "linux", "original"),
                result_env("a2", "pass", "linux", "original"),
                result_env("mac", "fail", "macos", "original"),
            ],
        }),
    );
    assert_eq!(
        run_json(&root, &declare, 0)["lockfiles"],
        json!(["Cargo.lock"])
    );
    write_candidate(result("b", "pass", "original"));
    assert_eq!(
        run_json(&root, &input, 1)["reasons"][0]["field"]["binding"],
        "tree"
    );
    assert_eq!(run_json(&root, &policy, 0)["enabled"], false);
    assert_eq!(
        run_json(&root, &with_scope(&["reuse-log"]), 0)["entries"],
        json!([])
    );

    assert_eq!(
        run_json(
            &root,
            &with_scope(&["reuse-policy", "--check", "lint", "--enable"]),
            0
        )["enabled"],
        true
    );
    // Other repository remains isolated and disabled.
    assert_eq!(
        run_json(
            &root,
            &with_other_scope(&["reuse-policy", "--check", "lint"]),
            0
        )["enabled"],
        false
    );
    assert_eq!(
        run_json(
            &root,
            &with_other_scope(&["explain", "--input", "explain.json"]),
            1
        )["status"],
        "stale"
    );

    // Cross-tree failing verdict must NEVER reuse even when policy is enabled.
    write_pair(
        result("a", "fail", "original"),
        result("b", "pass", "original"),
    );
    let cross_fail = run_json(&root, &input_record, 1);
    assert_eq!(cross_fail["status"], "stale");
    assert_eq!(cross_fail["satisfies_rule"], false);
    assert_eq!(cross_fail["reused_across_trees"], false);
    assert_eq!(
        run_json(&root, &with_scope(&["reuse-log", "--check", "lint"]), 0)["entries"],
        json!([])
    );

    write_candidate(result("c", "pass", "changed"));
    let stale = run_json(&root, &input, 1);
    assert_eq!(
        stale["reasons"],
        json!([{
            "reason": "changed", "field": {"input": {"kind": "lockfile", "name": "Cargo.lock"}},
            "recorded": "original", "candidate": "changed",
        }])
    );
    let text = run(&root, &input);
    assert_eq!(text.status.code(), Some(1));
    assert!(
        String::from_utf8(text.stdout)
            .unwrap()
            .contains("lockfile \"Cargo.lock\" changed")
    );

    // Read-only explain evaluates cross-tree reuse without appending duplicate log rows.
    write_candidate(result("b", "pass", "original"));
    for _ in 0..2 {
        let explained = run_json(&root, &input, 0);
        assert_eq!(explained["status"], "applies");
        assert_eq!(explained["satisfies_rule"], true);
        assert_eq!(explained["reused_across_trees"], true);
    }
    assert_eq!(
        run_json(&root, &with_scope(&["reuse-log", "--check", "lint"]), 0)["entries"],
        json!([])
    );

    // Read-only explain also accepts repository scope from the input JSON file.
    write_json(
        &root,
        "explain-scoped.json",
        json!({
            "scope": {
                "provider": "github",
                "instance": "github.com",
                "repository": "owner/repo",
            },
            "result": result("a", "pass", "original"),
            "candidate": result("b", "pass", "original"),
        }),
    );
    let from_json_scope = run_json(&root, &["explain", "--input", "explain-scoped.json"], 0);
    assert_eq!(from_json_scope["satisfies_rule"], true);
    assert_eq!(from_json_scope["reused_across_trees"], true);
    assert_eq!(
        run_json(&root, &with_scope(&["reuse-log", "--check", "lint"]), 0)["entries"],
        json!([])
    );

    // Explicit --record writes one full audit entry scoped to owner/repo.
    assert_eq!(
        run_json(&root, &input_record, 0)["reused_across_trees"],
        true
    );
    let entries = run_json(&root, &with_scope(&["reuse-log", "--check", "lint"]), 0)["entries"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry["check_name"], "lint");
    assert_eq!(entry["source_result_id"], "run-a");
    assert_eq!(entry["verdict"], "pass");
    assert_eq!(entry["source_tree"], "a");
    assert_eq!(entry["target_tree"], "b");
    assert_eq!(entry["base_commit"], "base");
    assert_eq!(entry["workflow_digest"], "workflow");
    assert_eq!(entry["environment"], "linux");
    assert_eq!(entry["reporter"], "runner");
    assert_eq!(
        entry["matched_inputs"],
        json!([{"kind": "lockfile", "name": "Cargo.lock", "fingerprint": "original"}])
    );
    assert!(entry["recorded_at_ms"].as_i64().is_some_and(|ms| ms > 0));
    assert_eq!(
        run_json(&root, &with_other_scope(&["reuse-log"]), 0)["entries"],
        json!([])
    );

    assert_eq!(
        run_json(
            &root,
            &with_scope(&["reuse-policy", "--check", "lint", "--disable"]),
            0
        )["enabled"],
        false
    );
    assert_eq!(run_json(&root, &input, 1)["status"], "stale");
    std::fs::remove_dir_all(root).unwrap();
}
