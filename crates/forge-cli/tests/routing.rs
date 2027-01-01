use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

fn route(args: &[&str]) -> Output {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(root)
        .arg("route-sim")
        .args(args)
        .output()
        .unwrap()
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn replays_the_recorded_fixture_as_text_and_json() {
    let text = route(&[]);
    assert!(text.status.success(), "{:?}", text.stderr);
    let text = String::from_utf8(text.stdout).unwrap();
    for expected in [
        "Routing simulation (no dispatch)",
        "Recorded placement",
        "Current placement replay",
        "Routed replay",
        "Rejected github-windows-x64: platform mismatch",
        "without credits",
        "Recommendation:",
    ] {
        assert!(text.contains(expected), "missing {expected}: {text}");
    }

    let output = route(&[
        "--events",
        "fixtures/ordinality-2026-12-28/events.jsonl.gz",
        "--json",
    ]);
    assert!(output.status.success(), "{:?}", output.stderr);
    let parsed = json(&output);
    assert_eq!(parsed["schema"], "ordinality.forge.v1");
    assert_eq!(parsed["command"], "route-sim");
    assert_eq!(parsed["ok"], true);
    let data = &parsed["data"];
    let decisions = data["decisions"].as_array().unwrap();
    assert!(decisions.len() > 1_000);
    assert_eq!(data["recorded_placement"]["jobs"], decisions.len());
    assert_eq!(data["estimated_timing_jobs"], decisions.len());
    assert_eq!(data["routed_replay"]["jobs"], decisions.len());
    assert!(
        data["recorded_placement"]["cost_micro_usd"]
            .as_u64()
            .unwrap()
            > 0
    );
    let first = &decisions[0];
    assert_eq!(
        first["chosen_destination_id"],
        first["ranked_candidates"][0]["destination_id"]
    );
    assert!(
        first["explanation"]
            .as_str()
            .unwrap()
            .contains("landing delta")
    );
    assert_eq!(
        first["rejected_destinations"][0]["reasons"][0],
        "platform mismatch"
    );
    assert!(matches!(
        data["recommendation"]["decision"].as_str(),
        Some("Continue" | "Stop")
    ));
}

#[test]
fn distinguishes_measured_empty_and_unreadable_replays() {
    let root = std::env::temp_dir().join(format!("sup-routing-cli-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let path = root.join("events.jsonl");
    let args = ["--json", "--events", path.to_str().unwrap()];

    fs::write(&path, "\n").unwrap();
    let empty = route(&args);
    assert!(empty.status.success());
    let empty = json(&empty);
    assert_eq!(empty["data"]["decisions"], serde_json::json!([]));
    assert_eq!(empty["data"]["recommendation"]["decision"], "Stop");

    fs::write(&path, concat!(
        r#"{"kind":"revision","number":1,"index":0,"committed_at":10}"#, "\n",
        r#"{"kind":"pr_check","number":1,"index":0,"sequence":1,"name":"Privacy & hygiene guard","conclusion":"SUCCESS","submitted_at":20,"started_at":30,"completed_at":70}"#, "\n",
    )).unwrap();
    let measured = route(&args);
    assert!(measured.status.success());
    let measured = json(&measured);
    assert_eq!(measured["data"]["estimated_timing_jobs"], 0);
    assert_eq!(measured["data"]["recorded_placement"]["wait_secs"], 10);
    assert_eq!(measured["data"]["recorded_placement"]["run_secs"], 40);
    assert_eq!(
        measured["data"]["recorded_placement"]["cost_micro_usd"],
        6_000
    );

    fs::write(&path, concat!(
        r#"{"kind":"revision","number":1,"index":0,"committed_at":20}"#, "\n",
        r#"{"kind":"pr_check","number":1,"index":0,"sequence":1,"name":"Privacy & hygiene guard","conclusion":"SUCCESS","started_at":30,"completed_at":70}"#, "\n",
        r#"{"kind":"pr_check","number":1,"index":0,"sequence":2,"name":"Gitleaks secret scan","conclusion":"SUCCESS","started_at":30,"completed_at":65}"#, "\n",
        r#"{"kind":"pr_check","number":1,"index":0,"sequence":3,"name":"check (linux)","conclusion":"SUCCESS","completed_at":63}"#, "\n",
        r#"{"kind":"pr_check","number":1,"index":0,"sequence":4,"name":"check (windows)","conclusion":"SUCCESS","completed_at":61}"#, "\n",
        r#"{"kind":"pr_check","number":1,"index":0,"sequence":5,"name":"check (macos apple silicon)","conclusion":"SUCCESS","completed_at":62}"#, "\n",
        r#"{"kind":"pr_landed","number":1,"timestamp_ms":80000}"#, "\n",
    )).unwrap();
    let grouped = route(&args);
    assert!(grouped.status.success());
    let grouped = json(&grouped);
    assert_eq!(grouped["data"]["routed_replay"]["landing_delta_secs"], -7);
    assert_eq!(
        grouped["data"]["current_placement_replay"]["landing_delta_secs"],
        -7
    );
    assert_eq!(grouped["data"]["landing_time_saved_secs"], 0);

    fs::write(&path, "{").unwrap();
    let malformed = route(&args);
    assert_eq!(malformed.status.code(), Some(74));
    assert_eq!(json(&malformed)["data"]["error"], "invalid recorded events");

    fs::remove_dir_all(root).unwrap();
    let unreadable = route(&args);
    assert_eq!(unreadable.status.code(), Some(74));
    assert_eq!(json(&unreadable)["ok"], false);
    assert_eq!(route(&["--events", "--json"]).status.code(), Some(64));
}

#[test]
fn skips_ignored_events_and_validates_kind_and_excluded_checks() {
    let root = std::env::temp_dir().join(format!("sup-routing-edge-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir(&root).unwrap();
    let path = root.join("events.jsonl");
    let args = ["--json", "--events", path.to_str().unwrap()];

    fs::write(
        &path,
        concat!(
            r#"{"kind":"main","timestamp_ms":1000,"nested":{"ignored":[1,2,3]}}"#, "\n",
            r#"{"kind":"batch_opened","number":9,"members":[1,2,3]}"#, "\n",
            r#"{"kind":"pr_check","name":"non-required-check"}"#, "\n",
            r#"{"kind":"revision","number":1,"index":0,"committed_at":10}"#, "\n",
            r#"{"kind":"pr_check","number":1,"index":0,"sequence":1,"name":"Gitleaks secret scan","conclusion":"SUCCESS","started_at":15,"completed_at":35}"#, "\n",
        ),
    )
    .unwrap();
    let ok = route(&args);
    assert!(ok.status.success(), "{:?}", ok.stderr);
    let parsed = json(&ok);
    assert_eq!(parsed["data"]["excluded_checks"], 1);
    assert_eq!(parsed["data"]["recorded_placement"]["jobs"], 1);
    assert_eq!(parsed["data"]["recorded_placement"]["run_secs"], 20);

    for bad in [r#"{"number":1,"index":0}"#, r#"{"kind":"","number":1}"#] {
        fs::write(&path, bad).unwrap();
        let err = route(&args);
        assert_eq!(err.status.code(), Some(74), "{bad}");
        assert_eq!(json(&err)["data"]["error"], "invalid recorded events");
    }

    fs::remove_dir_all(root).unwrap();
}
