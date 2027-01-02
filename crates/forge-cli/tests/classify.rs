use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Output, Stdio};

use flate2::read::GzDecoder;
use serde_json::{Value, json};

fn sup(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .unwrap()
}

fn classify(input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["classify", "--input", "-", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn envelope(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn replays_labelled_batch_logs_with_recorded_check_outcomes() {
    let events = include_bytes!("../../../fixtures/ordinality-2026-12-28/events.jsonl.gz");
    let batches =
        include_bytes!("../../../fixtures/ordinality-2026-12-28/failed_batch_logs.json.gz");
    let batches: Vec<Value> = serde_json::from_reader(GzDecoder::new(&batches[..])).unwrap();
    let labels: BTreeMap<_, _> = batches
        .iter()
        .map(|batch| {
            (
                batch["number"].as_u64().unwrap(),
                batch["label"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(labels.len(), 60);
    let mut failed_checks = BTreeSet::new();
    for line in BufReader::new(GzDecoder::new(&events[..])).lines() {
        let event: Value = serde_json::from_str(&line.unwrap()).unwrap();
        if event["kind"] == "batch_check" && event["conclusion"] == "FAILURE" {
            let number = event["number"].as_u64().unwrap();
            if labels.contains_key(&number) {
                failed_checks.insert((number, event["name"].as_str().unwrap().to_owned()));
            }
        }
    }
    let mut attempts = Vec::new();
    for batch in &batches {
        let number = batch["number"].as_u64().unwrap();
        for (check, diagnostics) in batch["excerpts"].as_object().unwrap() {
            assert!(failed_checks.contains(&(number, check.clone())));
            attempts.push(json!({
                "id": number.to_string(), "check": check,
                "exit_reason": "failed", "diagnostics": diagnostics,
            }));
        }
    }
    let output = classify(&json!({"attempts": attempts}).to_string());
    assert!(output.status.success());
    let report = envelope(&output);
    let failures = report["data"]["failures"].as_array().unwrap();
    let mut classified = BTreeSet::new();
    for failure in failures {
        let number = failure["attempt"].as_str().unwrap().parse::<u64>().unwrap();
        classified.insert((number, failure["check"].as_str().unwrap()));
        assert_ne!(failure["class"], "flaky");
        if labels[&number] == "infrastructure" {
            assert_eq!(failure["class"], "infrastructure");
        }
    }
    assert_eq!(classified.len(), attempts.len());
    assert!(failures.iter().any(|failure| failure["class"] == "code"));
}

#[test]
fn classifies_all_three_recorded_windows_shards_from_test_evidence() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/ordinality-2026-12-28/windows-shard-failures.json"
    );
    let output = sup(&["classify", "--input", path, "--json"]);
    assert!(output.status.success());
    let report = envelope(&output);
    assert_eq!(report["command"], "classify");
    let data = &report["data"];
    assert_eq!(data["flaky_tests"], json!([]));
    let failures = data["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 4);
    let rows = [
        (
            "163454867877",
            "benchmark_50_request_burst_keepalive_reduces_handshakes_and_latency",
            "expected lower p50 latency",
        ),
        (
            "163454868004",
            "audit_query_format_jsonl_reduces_payload_and_limit_stops_early_on_large_log",
            "expected limit=5",
        ),
        (
            "163454867894",
            "https_client_reuses_pooled_tls13_stream_handles_chunked_and_retries_stale_socket",
            "third request must recover",
        ),
        (
            "163454867894",
            "admin_client_reuses_pooled_tls13_stream_and_recovers_after_server_idle_close",
            "admin_client must transparently retry",
        ),
    ];
    for (failure, (id, test, reason)) in failures.iter().zip(rows) {
        assert_eq!(failure["attempt"], id);
        assert_eq!(failure["class"], "code");
        assert_eq!(failure["signature"]["kind"], "nextest-fail");
        assert!(
            failure["signature"]["subject"]
                .as_str()
                .unwrap()
                .ends_with(test)
        );
        assert!(failure["diagnostic"].as_str().unwrap().contains(reason));
        assert_eq!(failure["suggest_rerun"], false);
        assert_eq!(failure["matching_passes"], 0);
    }
}

#[test]
fn lists_flaky_frequency_and_landings_and_never_calls_runner_loss_code() {
    let scope = json!({
        "tree": "tree", "commit": "commit", "base": "base", "workflow": "digest",
        "environment": "windows", "reporter": "trusted-ci", "reporter_trust": "trusted",
    });
    let output = classify(&json!({"attempts":[
        {"id":"1", "check":"test", "scope":scope, "exit_reason":"failed", "diagnostics":["FAIL: test_order (Example.Test)"], "delayed_landings":["42","42"]},
        {"id":"2", "check":"test", "scope":scope, "exit_reason":"passed", "passed_tests":["test_order (Example.Test)"]},
        {"id":"3", "check":"test", "scope":scope, "exit_reason":"infrastructure", "diagnostics":["error[E0425]: incomplete log snapshot","runner lost"]},
        {"id":"4", "check":"test", "exit_reason":"failed", "diagnostics":["Process completed with exit code 1."]},
    ]}).to_string());
    assert!(output.status.success());
    let data = &envelope(&output)["data"];
    assert_eq!(data["failures"][0]["class"], "flaky");
    assert_eq!(data["failures"][1]["class"], "infrastructure");
    assert_eq!(data["failures"][1]["suggest_rerun"], true);
    assert_eq!(data["failures"][2]["class"], "unknown");
    assert_eq!(
        data["flaky_tests"],
        json!([{
            "check": "test", "test": "test_order (Example.Test)",
            "failed_attempts": 1, "passed_attempts": 1, "delayed_landings": 1,
        }])
    );
}

#[test]
fn enforces_scope_trust_crash_pass_filtering_scoped_flaky_counts_and_multi_fail_flakes() {
    let trusted = json!({
        "tree": "tree-a", "commit": "commit-a", "base": "base", "workflow": "digest",
        "environment": "linux", "reporter": "ci", "reporter_trust": "trusted",
    });
    let untrusted = json!({
        "tree": "tree-u", "commit": "commit-u", "base": "base", "workflow": "digest",
        "environment": "linux", "reporter": "fork-ci", "reporter_trust": "untrusted",
    });
    let omitted_trust = json!({
        "tree": "tree-o", "commit": "commit-o", "base": "base", "workflow": "digest",
        "environment": "linux", "reporter": "unknown-ci",
    });
    let output = classify(&json!({"attempts":[
        // Untrusted reporter cannot mark flaky_test flaky.
        {"id":"u1", "check":"test", "scope":untrusted, "exit_reason":"failed", "diagnostics":["FAIL [ 0.100s] (1/1) my-crate flaky_test"]},
        {"id":"u2", "check":"test", "scope":untrusted, "exit_reason":"passed", "passed_tests":["my-crate flaky_test"]},
        // Omitted reporter_trust defaults to unknown and cannot mark omitted_test flaky.
        {"id":"o1", "check":"test", "scope":omitted_trust, "exit_reason":"failed", "diagnostics":["FAIL [ 0.100s] (1/1) my-crate omitted_test"]},
        {"id":"o2", "check":"test", "scope":omitted_trust, "exit_reason":"passed", "passed_tests":["my-crate omitted_test"]},
        // Crash-exit passed_tests cannot mark crash_test flaky.
        {"id":"c1", "check":"test", "scope":trusted, "exit_reason":"failed", "diagnostics":["FAIL [ 0.100s] (1/1) my-crate crash_test"]},
        {"id":"c2", "check":"test", "scope":trusted, "exit_reason":"infrastructure", "passed_tests":["my-crate crash_test"]},
        {"id":"c3", "check":"test", "scope":trusted, "exit_reason":"failed", "diagnostics":["No space left on device"], "passed_tests":["my-crate crash_test"]},
        // 2-fail / 1-pass on the same trusted scope classifies as flaky with suggest_rerun = false,
        // while an unscoped PR failure stays code and is omitted from flaky_tests.
        {"id":"h1", "check":"test", "scope":trusted, "exit_reason":"failed", "diagnostics":["FAIL [ 0.100s] (1/1) my-crate heavy_flake"], "delayed_landings":["10"]},
        {"id":"h2", "check":"test", "scope":trusted, "exit_reason":"failed", "diagnostics":["FAIL [ 0.200s] (1/1) my-crate heavy_flake"], "delayed_landings":["10","11"]},
        {"id":"h3", "check":"test", "scope":trusted, "exit_reason":"passed", "passed_tests":["my-crate heavy_flake"]},
        {"id":"h4", "check":"test", "exit_reason":"failed", "diagnostics":["FAIL [ 0.300s] (1/1) my-crate heavy_flake"], "delayed_landings":["99"]},
    ]}).to_string());
    assert!(output.status.success());
    let data = &envelope(&output)["data"];
    let failures = data["failures"].as_array().unwrap();
    let by_attempt = |id: &str| failures.iter().find(|f| f["attempt"] == id).unwrap();

    assert_eq!(by_attempt("u1")["class"], "code");
    assert_eq!(by_attempt("o1")["class"], "code");
    assert_eq!(by_attempt("c1")["class"], "code");
    assert_eq!(by_attempt("c1")["matching_passes"], 0);
    assert_eq!(by_attempt("h1")["class"], "flaky");
    assert_eq!(by_attempt("h1")["matching_failures"], 2);
    assert_eq!(by_attempt("h1")["matching_passes"], 1);
    assert_eq!(by_attempt("h1")["suggest_rerun"], false);
    assert_eq!(by_attempt("h2")["class"], "flaky");
    assert_eq!(by_attempt("h2")["suggest_rerun"], false);
    assert_eq!(by_attempt("h4")["class"], "code");

    assert_eq!(
        data["flaky_tests"],
        json!([{
            "check": "test", "test": "my-crate heavy_flake",
            "failed_attempts": 2, "passed_attempts": 1, "delayed_landings": 2,
        }])
    );
}

#[test]
fn handles_empty_input_and_reports_usage_read_and_schema_errors() {
    let empty = classify(r#"{"attempts":[]}"#);
    assert!(empty.status.success());
    assert_eq!(
        envelope(&empty)["data"],
        json!({"failures": [], "flaky_tests": []})
    );

    for input in [
        "{",
        "{}",
        r#"{"attempts":[{"id":"1","check":"x","exit_reason":"timeout"}]}"#,
        r#"{"attempts":[{"id":"1","check":"x","exit_reason":"passed"},{"id":"1","check":"x","exit_reason":"failed"}]}"#,
        r#"{"attempts":[{"id":"1","check":"x","exit_reason":"passed","scope":{"tree":"t","base":"b","workflow":"w","environment":"e","reporter":"r","reporter_trust":"trusted"}}]}"#,
        r#"{"attempts":[{"id":"1","check":"x","exit_reason":"passed","scope":{"tree":"t","commit":"c","base":"b","workflow":"w","environment":"e","reporter":"r","reporter_trust":"bogus"}}]}"#,
    ] {
        let invalid = classify(input);
        assert_eq!(invalid.status.code(), Some(1));
        assert_eq!(envelope(&invalid)["ok"], false);
    }

    let unreadable = sup(&["classify", "--input", "missing-attempts.json", "--json"]);
    assert_eq!(unreadable.status.code(), Some(74));
    assert_eq!(
        envelope(&unreadable)["data"]["error"],
        "cannot read check attempts"
    );
    let usage = sup(&["classify", "--json"]);
    assert_eq!(usage.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&usage.stderr).contains("Usage: sup classify"));
}

#[test]
fn accepts_reporter_trusted_alias_rejects_conflicts_and_warns_on_untrusted_scopes() {
    let classify_text = |input: &str| -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["classify", "--input", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };

    // 1. Boolean reporter_trusted: true works identically to reporter_trust: "trusted".
    let trusted_alias = json!({
        "tree": "t1", "commit": "c1", "base": "b1", "workflow": "w1",
        "environment": "linux", "reporter": "ci", "reporter_trusted": true,
    });
    let payload = json!({"attempts": [
        {"id": "1", "check": "test", "scope": trusted_alias, "exit_reason": "failed", "diagnostics": ["FAIL [ 0.100s] (1/1) pkg test_alias"]},
        {"id": "2", "check": "test", "scope": trusted_alias, "exit_reason": "passed", "passed_tests": ["pkg test_alias"]},
    ]})
    .to_string();
    let out = classify(&payload);
    assert!(out.status.success());
    let data = &envelope(&out)["data"];
    assert_eq!(data["failures"][0]["class"], "flaky");
    assert!(data.get("warnings").is_none());

    // 2. Compatible reporter_trust + reporter_trusted succeeds.
    let compatible = json!({
        "tree": "t1", "commit": "c1", "base": "b1", "workflow": "w1",
        "environment": "linux", "reporter": "ci",
        "reporter_trust": "trusted", "reporter_trusted": true,
    });
    let out = classify(
        &json!({"attempts": [
            {"id": "1", "check": "test", "scope": compatible, "exit_reason": "passed"},
        ]})
        .to_string(),
    );
    assert!(out.status.success());
    assert!(envelope(&out)["data"].get("warnings").is_none());

    // 3. Conflicting reporter_trust and reporter_trusted values are rejected.
    for (trust, trusted) in [
        ("trusted", false),
        ("untrusted", true),
        ("unknown", true),
        ("unknown", false),
    ] {
        let bad_scope = json!({
            "tree": "t1", "commit": "c1", "base": "b1", "workflow": "w1",
            "environment": "linux", "reporter": "ci",
            "reporter_trust": trust, "reporter_trusted": trusted,
        });
        let bad = classify(
            &json!({"attempts": [
                {"id": "1", "check": "test", "scope": bad_scope, "exit_reason": "passed"},
            ]})
            .to_string(),
        );
        assert_eq!(bad.status.code(), Some(1));
        assert_eq!(envelope(&bad)["ok"], false);
        assert!(
            envelope(&bad)["data"]["error"]
                .as_str()
                .unwrap()
                .contains("conflict")
        );
    }

    // 4. Non-boolean reporter_trusted is rejected.
    let bad_type = classify(
        &json!({"attempts": [
            {"id": "1", "check": "test", "scope": {
                "tree": "t1", "commit": "c1", "base": "b1", "workflow": "w1",
                "environment": "linux", "reporter": "ci", "reporter_trusted": "yes",
            }, "exit_reason": "passed"},
        ]})
        .to_string(),
    );
    assert_eq!(bad_type.status.code(), Some(1));
    assert_eq!(envelope(&bad_type)["ok"], false);

    // 5. Omitted trust and untrusted reporter_trusted: false emit warnings in JSON and human output
    //    while failing closed (never marking flaky).
    let omitted = json!({
        "tree": "t2", "commit": "c2", "base": "b2", "workflow": "w2",
        "environment": "linux", "reporter": "ci",
    });
    let untrusted_bool = json!({
        "tree": "t3", "commit": "c3", "base": "b3", "workflow": "w3",
        "environment": "linux", "reporter": "fork-ci", "reporter_trusted": false,
    });
    let warn_payload = json!({"attempts": [
        {"id": "o1", "check": "test", "scope": omitted, "exit_reason": "failed", "diagnostics": ["FAIL [ 0.100s] (1/1) pkg test_omitted"]},
        {"id": "o2", "check": "test", "scope": omitted, "exit_reason": "passed", "passed_tests": ["pkg test_omitted"]},
        {"id": "u1", "check": "test", "scope": untrusted_bool, "exit_reason": "failed", "diagnostics": ["FAIL [ 0.100s] (1/1) pkg test_untrusted"]},
        {"id": "u2", "check": "test", "scope": untrusted_bool, "exit_reason": "passed", "passed_tests": ["pkg test_untrusted"]},
    ]})
    .to_string();

    let json_out = classify(&warn_payload);
    assert!(json_out.status.success());
    let data = &envelope(&json_out)["data"];
    assert_eq!(data["flaky_tests"], json!([]));
    assert_eq!(data["failures"][0]["class"], "code");
    assert_eq!(data["failures"][1]["class"], "code");
    let warnings = data["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 4);
    assert!(warnings[0].as_str().unwrap().contains("o1"));
    assert!(warnings[0].as_str().unwrap().contains("unknown"));
    assert!(warnings[2].as_str().unwrap().contains("u1"));
    assert!(warnings[2].as_str().unwrap().contains("untrusted"));

    let text_out = classify_text(&warn_payload);
    assert!(text_out.status.success());
    let stderr = String::from_utf8(text_out.stderr).unwrap();
    assert!(stderr.contains("WARNING:"));
    assert!(stderr.contains("o1"));
    assert!(stderr.contains("u1"));
}
