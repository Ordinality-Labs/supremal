mod common;

use std::path::Path;
use std::process::Output;

use common::CheckoutGuard;
use serde_json::{Value, json};

fn run(guard: &CheckoutGuard, args: &[&str]) -> Output {
    guard
        .sup_command()
        .arg("result")
        .args(args)
        .output()
        .unwrap()
}

fn run_json(guard: &CheckoutGuard, args: &[&str], expected: i32) -> Value {
    let mut flags = args.to_vec();
    flags.push("--json");
    let output = run(guard, &flags);
    assert_eq!(output.status.code(), Some(expected), "{output:?}");
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema"], "ordinality.forge.v1");
    assert_eq!(value["ok"], expected == 0);
    value["data"].clone()
}

fn write_json(root: &Path, file: &str, value: Value) {
    std::fs::write(root.join(file), value.to_string()).unwrap();
}

fn result(tree: &str, verdict: &str, fingerprint: &str) -> Value {
    json!({
        "id": format!("run-{tree}"), "verdict": verdict, "tree": tree,
        "base_commit": "base", "check_name": "lint", "workflow_digest": "workflow",
        "environment": "linux", "reporter": "runner", "reporter_trusted": true,
        "inputs": [{"kind": "lockfile", "name": "Cargo.lock", "fingerprint": fingerprint}],
    })
}

#[test]
fn explains_exposes_contradictions_and_only_logs_real_opt_in_reuses() {
    let guard = CheckoutGuard::new("results");
    let scratch = guard.scratch_dir();
    let explain_path = scratch.join("explain.json");
    let declaration_path = scratch.join("declaration.json");
    let absent_path = scratch.join("absent.json");
    let store_path = scratch.join("results.db");

    let explain_str = explain_path.to_str().unwrap();
    let declaration_str = declaration_path.to_str().unwrap();
    let absent_str = absent_path.to_str().unwrap();
    let store_str = store_path.to_str().unwrap();

    let default_input = ["explain", "--input", explain_str];
    let default_policy = ["reuse-policy", "--check", "lint"];
    let input = ["explain", "--input", explain_str, "--store", store_str];
    let declare = [
        "declare-inputs",
        "--input",
        declaration_str,
        "--store",
        store_str,
    ];
    let policy = ["reuse-policy", "--check", "lint", "--store", store_str];

    let write_candidate = |candidate| {
        write_json(
            scratch,
            "explain.json",
            json!({
                "result": result("a", "pass", "original"), "candidate": candidate,
            }),
        );
    };

    // Read-only commands with default store path must leave the dirty checkout byte-identical.
    assert_eq!(run_json(&guard, &["reuse-log"], 0)["entries"], json!([]));
    assert_eq!(run_json(&guard, &default_policy, 0)["enabled"], false);
    write_candidate(result("a", "pass", "original"));
    let exact = run_json(&guard, &default_input, 0);
    assert_eq!(exact["status"], "applies");
    assert_eq!(exact["reused_across_trees"], false);
    assert!(!guard.checkout_dir().join(".supremal").exists());
    guard.assert_clean();

    write_candidate(json!({}));
    let unknown = run_json(&guard, &input, 2);
    assert_eq!(unknown["status"], "cannot-tell");
    assert!(unknown["reasons"].as_array().unwrap().iter().any(|reason| {
        reason["field"]["binding"] == "workflow digest" && reason["candidate_missing"] == true
    }));
    assert!(
        run_json(
            &guard,
            &["explain", "--input", absent_str, "--store", store_str],
            74
        )["error"]
            .is_string()
    );
    run_json(&guard, &["reuse-log", "--enable", "--store", store_str], 64);

    let declaration =
        json!({"check_name": "lint", "class": "composable", "lockfiles": ["Cargo.lock"]});
    write_json(
        scratch,
        "declaration.json",
        json!({
            "declaration": declaration,
            "history": [result("a", "pass", "original"), result("bad", "fail", "original")],
        }),
    );
    let rejected = run_json(&guard, &declare, 1);
    assert_eq!(
        rejected["contradiction"],
        json!({
            "first": {"id": "run-a", "tree": "a", "verdict": "pass"},
            "second": {"id": "run-bad", "tree": "bad", "verdict": "fail"},
        })
    );
    write_json(
        scratch,
        "declaration.json",
        json!({
            "declaration": declaration,
            "history": [result("a", "pass", "original"), result("fixed", "fail", "changed")],
        }),
    );
    assert_eq!(
        run_json(&guard, &declare, 0)["lockfiles"],
        json!(["Cargo.lock"])
    );
    write_candidate(result("b", "pass", "original"));
    assert_eq!(
        run_json(&guard, &input, 1)["reasons"][0]["field"]["binding"],
        "tree"
    );
    assert_eq!(run_json(&guard, &policy, 0)["enabled"], false);
    assert_eq!(
        run_json(&guard, &["reuse-log", "--store", store_str], 0)["entries"],
        json!([])
    );

    assert_eq!(
        run_json(
            &guard,
            &[
                "reuse-policy",
                "--check",
                "lint",
                "--enable",
                "--store",
                store_str
            ],
            0
        )["enabled"],
        true
    );
    write_candidate(result("c", "pass", "changed"));
    let stale = run_json(&guard, &input, 1);
    assert_eq!(
        stale["reasons"],
        json!([{
            "reason": "changed", "field": {"input": {"kind": "lockfile", "name": "Cargo.lock"}},
            "recorded": "original", "candidate": "changed",
        }])
    );
    let text = run(&guard, &input);
    assert_eq!(text.status.code(), Some(1));
    assert!(
        String::from_utf8(text.stdout)
            .unwrap()
            .contains("lockfile \"Cargo.lock\" changed")
    );
    write_candidate(result("b", "pass", "original"));
    assert_eq!(run_json(&guard, &input, 0)["reused_across_trees"], true);
    assert_eq!(
        run_json(
            &guard,
            &["reuse-log", "--check", "lint", "--store", store_str],
            0
        )["entries"],
        json!([{
            "check_name": "lint", "source_result_id": "run-a", "source_tree": "a", "target_tree": "b",
            "matched_inputs": [{"kind": "lockfile", "name": "Cargo.lock", "fingerprint": "original"}],
        }])
    );
    assert_eq!(
        run_json(
            &guard,
            &[
                "reuse-policy",
                "--check",
                "lint",
                "--disable",
                "--store",
                store_str
            ],
            0
        )["enabled"],
        false
    );
    assert_eq!(run_json(&guard, &input, 1)["status"], "stale");
    guard.assert_clean();
}
