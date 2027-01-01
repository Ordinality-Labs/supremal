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
    let root = std::env::temp_dir().join(format!("sup-cli-results-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let input = ["explain", "--input", "explain.json"];
    let declare = ["declare-inputs", "--input", "declaration.json"];
    let policy = ["reuse-policy", "--check", "lint"];
    let write_candidate = |candidate| {
        write_json(
            &root,
            "explain.json",
            json!({
                "result": result("a", "pass", "original"), "candidate": candidate,
            }),
        );
    };

    assert_eq!(run_json(&root, &["reuse-log"], 0)["entries"], json!([]));
    assert_eq!(run_json(&root, &policy, 0)["enabled"], false);
    write_candidate(result("a", "pass", "original"));
    let exact = run_json(&root, &input, 0);
    assert_eq!(exact["status"], "applies");
    assert_eq!(exact["reused_across_trees"], false);
    assert!(!root.join(".supremal").exists());

    write_candidate(json!({}));
    let unknown = run_json(&root, &input, 2);
    assert_eq!(unknown["status"], "cannot-tell");
    assert!(unknown["reasons"].as_array().unwrap().iter().any(|reason| {
        reason["field"]["binding"] == "workflow digest" && reason["candidate_missing"] == true
    }));
    assert!(run_json(&root, &["explain", "--input", "absent.json"], 74)["error"].is_string());
    run_json(&root, &["reuse-log", "--enable"], 64);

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
            "first": {
                "id": {"trust": "untrusted", "source": "result_id", "truncated": false, "text": "run-a"},
                "tree": {"trust": "untrusted", "source": "tree_oid", "truncated": false, "text": "a"},
                "verdict": "pass",
            },
            "second": {
                "id": {"trust": "untrusted", "source": "result_id", "truncated": false, "text": "run-bad"},
                "tree": {"trust": "untrusted", "source": "tree_oid", "truncated": false, "text": "bad"},
                "verdict": "fail",
            },
        })
    );
    write_json(
        &root,
        "declaration.json",
        json!({
            "declaration": declaration,
            "history": [result("a", "pass", "original"), result("fixed", "fail", "changed")],
        }),
    );
    assert_eq!(
        run_json(&root, &declare, 0)["lockfiles"],
        json!([{"trust": "untrusted", "source": "lockfile", "truncated": false, "text": "Cargo.lock"}])
    );
    write_candidate(result("b", "pass", "original"));
    assert_eq!(
        run_json(&root, &input, 1)["reasons"][0]["field"]["binding"],
        "tree"
    );
    assert_eq!(run_json(&root, &policy, 0)["enabled"], false);
    assert_eq!(run_json(&root, &["reuse-log"], 0)["entries"], json!([]));

    assert_eq!(
        run_json(&root, &["reuse-policy", "--check", "lint", "--enable"], 0)["enabled"],
        true
    );
    write_candidate(result("c", "pass", "changed"));
    let stale = run_json(&root, &input, 1);
    assert_eq!(
        stale["reasons"],
        json!([{
            "reason": "changed",
            "field": {
                "input": {
                    "kind": "lockfile",
                    "name": {"trust": "untrusted", "source": "input_name", "truncated": false, "text": "Cargo.lock"},
                }
            },
            "recorded": {"trust": "untrusted", "source": "input_value", "truncated": false, "text": "original"},
            "candidate": {"trust": "untrusted", "source": "input_value", "truncated": false, "text": "changed"},
        }])
    );
    let text = run(&root, &input);
    assert_eq!(text.status.code(), Some(1));
    assert!(
        String::from_utf8(text.stdout)
            .unwrap()
            .contains("lockfile \"Cargo.lock\" changed")
    );
    write_candidate(result("b", "pass", "original"));
    assert_eq!(run_json(&root, &input, 0)["reused_across_trees"], true);
    assert_eq!(
        run_json(&root, &["reuse-log", "--check", "lint"], 0)["entries"],
        json!([{
            "check_name": {"trust": "untrusted", "source": "check_name", "truncated": false, "text": "lint"},
            "source_result_id": {"trust": "untrusted", "source": "result_id", "truncated": false, "text": "run-a"},
            "source_tree": {"trust": "untrusted", "source": "tree_oid", "truncated": false, "text": "a"},
            "target_tree": {"trust": "untrusted", "source": "tree_oid", "truncated": false, "text": "b"},
            "matched_inputs": [{
                "kind": "lockfile",
                "name": {"trust": "untrusted", "source": "input_name", "truncated": false, "text": "Cargo.lock"},
                "fingerprint": {"trust": "untrusted", "source": "input_fingerprint", "truncated": false, "text": "original"},
            }],
        }])
    );
    assert_eq!(
        run_json(&root, &["reuse-policy", "--check", "lint", "--disable"], 0)["enabled"],
        false
    );
    assert_eq!(run_json(&root, &input, 1)["status"], "stale");
    std::fs::remove_dir_all(root).unwrap();
}
