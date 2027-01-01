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
fn replays_rfc3339_submitted_at_and_runner_labels() {
    let root = std::env::temp_dir().join(format!("sup-routing-labels-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir(&root).unwrap();
    let path = root.join("events.jsonl");

    fs::write(
        &path,
        concat!(
            r#"{"kind":"revision","number":7,"index":0,"committed_at":"2026-12-28T10:00:00Z"}"#,
            "\n",
            r#"{"kind":"pr_check","number":7,"index":0,"sequence":1,"name":"Privacy & hygiene guard","conclusion":"SUCCESS","submitted_at":"2026-12-28T10:00:10Z","started_at":"2026-12-28T10:00:25Z","completed_at":"2026-12-28T10:01:25Z","runner_labels":["ubuntu-latest-4-cores"]}"#,
            "\n",
        ),
    )
    .unwrap();

    let output = route(&["--json", "--events", path.to_str().unwrap()]);
    assert!(output.status.success(), "{:?}", output.stderr);
    let parsed = json(&output);
    let data = &parsed["data"];
    assert_eq!(data["recorded_submission_jobs"], 1);
    assert_eq!(data["recorded_runner_label_jobs"], 1);
    assert_eq!(data["recorded_placement"]["wait_secs"], 15);
    assert_eq!(data["recorded_placement"]["run_secs"], 60);
    // 1 minute on github-linux-x64-4core = 12_000 micro-USD (vs 6_000 on 2-core linux).
    assert_eq!(data["recorded_placement"]["cost_micro_usd"], 12_000);
    assert_eq!(
        data["decisions"][0]["actual_destination_id"],
        "github-linux-x64-4core"
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn compares_predicted_and_actual_dispatched_runs_with_spending_jobs() {
    use forge_core::budget::{Cost, Limits, Period, Scope};
    use forge_store::SqliteStore;
    use forge_store::budget::{BudgetStore, JobRequest};
    use forge_store::dispatch::DispatchedRunRecord;

    let root =
        std::env::temp_dir().join(format!("sup-routing-actual-report-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir(&root).unwrap();
    let db_path = root.join("supremal.db");

    // Seed a spending_jobs row via BudgetStore.
    {
        let mut budgets = BudgetStore::open(&db_path).unwrap();
        budgets
            .set_budget(
                Scope {
                    period: Period::Daily,
                    repository: None,
                    provider: None,
                    agent: None,
                },
                Limits {
                    money: Some(1_000_000),
                    minutes: Some(100),
                },
            )
            .unwrap();
        let req = JobRequest {
            id: "spend-job-1",
            repository: "Ordinality-Labs/ordinality",
            provider: "github",
            agent: "ci",
            account: "acct-1",
            list_money: Some(12_000),
            minutes: Some(2),
            quota_minutes: None,
        };
        budgets.reserve(req, || Ok(1_000)).unwrap();
        budgets
            .approve("spend-job-1", Limits::default(), || Ok(1_000))
            .unwrap();
        budgets
            .settle(
                "spend-job-1",
                Cost {
                    money: 18_000,
                    minutes: 3,
                },
                18_000,
            )
            .unwrap();
    }

    // Seed one run with full predictions + spending link and one legacy run with null predictions.
    {
        let store = SqliteStore::open(&db_path).unwrap();
        store
            .upsert_dispatched_run(&DispatchedRunRecord {
                id: "dispatch-1".into(),
                idempotency_key: "key-1".into(),
                repository: "Ordinality-Labs/ordinality".into(),
                workflow: "check.yml".into(),
                target_ref: "refs/heads/main".into(),
                head_sha: "sha-1".into(),
                runner_label: "ubuntu-latest".into(),
                destination_id: "github-linux-x64".into(),
                github_run_id: Some(8001),
                status: "completed".into(),
                conclusion: Some("success".into()),
                superseded_by: None,
                duration_secs: 130,
                minutes_used: 3,
                created_at_ms: 1_000,
                updated_at_ms: 150_000,
                spending_job_id: Some("spend-job-1".into()),
                price_per_min_micro_usd: Some(6_000),
                predicted_wait_secs: Some(10),
                predicted_run_secs: Some(110),
                predicted_cost_micro_usd: Some(12_000),
                actual_wait_secs: Some(14),
                actual_cost_micro_usd: Some(18_000),
            })
            .unwrap();
        store
            .upsert_dispatched_run(&DispatchedRunRecord {
                id: "dispatch-legacy".into(),
                idempotency_key: "key-legacy".into(),
                repository: "Ordinality-Labs/ordinality".into(),
                workflow: "check.yml".into(),
                target_ref: "refs/heads/main".into(),
                head_sha: "sha-0".into(),
                runner_label: "ubuntu-latest".into(),
                destination_id: "github-linux-x64".into(),
                github_run_id: Some(8000),
                status: "completed".into(),
                conclusion: Some("success".into()),
                superseded_by: None,
                duration_secs: 45,
                minutes_used: 1,
                created_at_ms: 500,
                updated_at_ms: 50_000,
                spending_job_id: None,
                price_per_min_micro_usd: None,
                predicted_wait_secs: None,
                predicted_run_secs: None,
                predicted_cost_micro_usd: None,
                actual_wait_secs: None,
                actual_cost_micro_usd: None,
            })
            .unwrap();
    }

    let db_str = db_path.to_str().unwrap();
    let json_out = route(&[
        "--actual",
        "--db",
        db_str,
        "--repo",
        "Ordinality-Labs/ordinality",
        "--json",
    ]);
    assert!(json_out.status.success(), "{:?}", json_out.stderr);
    let parsed = json(&json_out);
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["command"], "route-sim");
    let totals = &parsed["data"]["totals"];
    assert_eq!(totals["runs"], 2);
    assert_eq!(totals["runs_with_predictions"], 1);
    assert_eq!(totals["runs_with_spending_job"], 1);
    assert_eq!(totals["predicted_wait_secs"], 10);
    assert_eq!(totals["actual_wait_secs"], 14);
    assert_eq!(totals["predicted_run_secs"], 110);
    assert_eq!(totals["actual_run_secs"], 175);
    assert_eq!(totals["predicted_cost_micro_usd"], 12_000);
    assert_eq!(totals["actual_cost_micro_usd"], 18_000);
    assert_eq!(totals["spending_estimate_money_micro_usd"], 12_000);
    assert_eq!(totals["spending_actual_money_micro_usd"], 18_000);

    let runs = parsed["data"]["runs"].as_array().unwrap();
    let tracked = runs.iter().find(|r| r["id"] == "dispatch-1").unwrap();
    assert_eq!(tracked["wait_delta_secs"], 4);
    assert_eq!(tracked["run_delta_secs"], 20);
    assert_eq!(tracked["cost_delta_micro_usd"], 6_000);
    assert_eq!(tracked["spending_job"]["state"], "settled");
    assert_eq!(tracked["spending_job"]["actual_minutes"], 3);

    // Also verify `sup report routing --db <path>` text output.
    let report_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["report", "routing", "--db", db_str])
        .output()
        .unwrap();
    assert!(report_out.status.success(), "{:?}", report_out.stderr);
    let text = String::from_utf8(report_out.stdout).unwrap();
    assert!(text.contains("Dispatched run comparison (predicted vs actual): 2 runs."));
    assert!(text.contains("dispatch-1"));
    assert!(
        text.contains("Totals: wait 10s -> 14s, run 110s -> 175s, cost 12000 -> 18000 micro-USD.")
    );

    fs::remove_dir_all(root).unwrap();
}
