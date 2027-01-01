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
    assert_eq!(route(&["--catalog", "--json"]).status.code(), Some(64));
}

#[test]
fn models_all_five_required_checks_on_recorded_fixture() {
    let output = route(&[
        "--events",
        "fixtures/ordinality-2026-12-28/events.jsonl.gz",
        "--json",
    ]);
    assert!(output.status.success(), "{:?}", output.stderr);
    let parsed = json(&output);
    let data = &parsed["data"];
    assert_eq!(data["excluded_checks"], 223);
    let decisions = data["decisions"].as_array().unwrap();
    assert_eq!(decisions.len(), 4_474);
    for check in [
        "check (linux)",
        "check (windows)",
        "check (macos apple silicon)",
        "Gitleaks secret scan",
        "Privacy & hygiene guard",
    ] {
        assert!(
            decisions.iter().any(|d| d["check_name"] == check),
            "expected modeled decisions for {check}"
        );
    }
}

#[test]
fn supports_custom_catalog_with_credits_budgets_and_unknown_prices() {
    let root = std::env::temp_dir().join(format!("sup-routing-catalog-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir(&root).unwrap();
    let events_path = root.join("events.jsonl");
    let catalog_path = root.join("catalog.json");

    fs::write(
        &events_path,
        concat!(
            r#"{"kind":"revision","number":1,"index":0,"committed_at":100}"#, "\n",
            r#"{"kind":"pr_check","number":1,"index":0,"sequence":1,"name":"check (linux)","conclusion":"SUCCESS","submitted_at":100,"started_at":100,"completed_at":160}"#, "\n",
            r#"{"kind":"pr_check","number":1,"index":0,"sequence":2,"name":"check (windows)","conclusion":"SUCCESS","submitted_at":110,"started_at":110,"completed_at":170}"#, "\n",
            r#"{"kind":"pr_check","number":1,"index":0,"sequence":3,"name":"check (macos apple silicon)","conclusion":"SUCCESS","submitted_at":120,"started_at":120,"completed_at":180}"#, "\n",
        ),
    )
    .unwrap();

    // 1. Credit-funded alternative runner reduces net cost and returns Continue.
    fs::write(
        &catalog_path,
        serde_json::json!({
            "destinations": [
                {
                    "id": "github-linux-x64",
                    "platform": "linux",
                    "arch": "x64",
                    "capacity": 4,
                    "price_per_min_micro_usd": 6000,
                    "provider": "github",
                    "account": "default"
                },
                {
                    "id": "cloud-linux-x64",
                    "platform": "linux",
                    "arch": "x64",
                    "capacity": 4,
                    "price_per_min_micro_usd": 8000,
                    "provider": "cloud",
                    "account": "promo"
                },
                {
                    "id": "github-windows-x64",
                    "platform": "windows",
                    "arch": "x64",
                    "capacity": 4,
                    "price_per_min_micro_usd": 10000,
                    "provider": "github",
                    "account": "default"
                },
                {
                    "id": "github-macos-arm64",
                    "platform": "macos",
                    "arch": "arm64",
                    "capacity": 4,
                    "price_per_min_micro_usd": 62000,
                    "provider": "github",
                    "account": "default"
                }
            ],
            "credits": [
                {
                    "provider": "cloud",
                    "account": "promo",
                    "balance_micro_usd": 10000,
                    "expires_at_ms": 2000000000000i64
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let credited = route(&[
        "--events",
        events_path.to_str().unwrap(),
        "--catalog",
        catalog_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(credited.status.success(), "{:?}", credited.stderr);
    let parsed = json(&credited);
    let data = &parsed["data"];
    assert_eq!(data["recommendation"]["decision"], "Continue");
    assert_eq!(data["routed_replay"]["credits_used_micro_usd"], 8_000);
    assert_eq!(data["net_cost_saved_micro_usd"], 6_000);
    assert_eq!(
        data["decisions"][0]["chosen_destination_id"],
        "cloud-linux-x64"
    );
    assert_eq!(
        data["decisions"][0]["ranked_candidates"][0]["predicted_net_cost_micro_usd"],
        0
    );

    // 2. Unknown price and tight budget cap flag jobs for approval and return Stop.
    fs::write(
        &catalog_path,
        serde_json::json!({
            "destinations": [
                {
                    "id": "github-linux-x64",
                    "platform": "linux",
                    "arch": "x64",
                    "capacity": 4,
                    "price_per_min_micro_usd": null,
                    "provider": "github",
                    "account": "default"
                },
                {
                    "id": "github-windows-x64",
                    "platform": "windows",
                    "arch": "x64",
                    "capacity": 4,
                    "price_per_min_micro_usd": 10000,
                    "provider": "github",
                    "account": "default"
                },
                {
                    "id": "github-macos-arm64",
                    "platform": "macos",
                    "arch": "arm64",
                    "capacity": 4,
                    "price_per_min_micro_usd": 62000,
                    "provider": "github",
                    "account": "default"
                }
            ],
            "budgets": [
                {
                    "id": 1,
                    "period": "all_time",
                    "provider": "github",
                    "money_micro_usd": 15000
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let blocked = route(&[
        "--events",
        events_path.to_str().unwrap(),
        "--catalog",
        catalog_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(blocked.status.success(), "{:?}", blocked.stderr);
    let parsed = json(&blocked);
    let data = &parsed["data"];
    assert_eq!(data["recommendation"]["decision"], "Stop");
    assert_eq!(data["routed_replay"]["approval_required_jobs"], 2);
    assert_eq!(data["routed_replay"]["unpriced_jobs"], 1);
    assert_eq!(data["decisions"][0]["chosen_destination_id"], Value::Null);
    assert_eq!(
        data["decisions"][0]["approval_required"][0]["reasons"][0],
        "list price is unknown"
    );
    assert_eq!(
        data["decisions"][1]["chosen_destination_id"],
        "github-windows-x64"
    );
    assert_eq!(data["decisions"][2]["chosen_destination_id"], Value::Null);
    assert!(
        data["decisions"][2]["approval_required"][0]["reasons"][0]
            .as_str()
            .unwrap()
            .contains("budget 1 exceeded")
    );

    // 3. Invalid catalog JSON returns exit code 74.
    fs::write(&catalog_path, "not json").unwrap();
    let invalid = route(&[
        "--events",
        events_path.to_str().unwrap(),
        "--catalog",
        catalog_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(invalid.status.code(), Some(74));
    assert_eq!(json(&invalid)["data"]["error"], "invalid runner catalog");

    fs::remove_dir_all(&root).unwrap();
}
