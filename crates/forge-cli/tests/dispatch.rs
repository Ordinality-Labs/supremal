use std::fs;
use std::path::PathBuf;
use std::process::Command;

use forge_core::ci_evidence::{CheckBinding, CiResult, ReporterTrust};
use forge_store::SqliteStore;
use forge_store::ci_evidence::CiScope;
use forge_store::dispatch::DispatchedRunRecord;
use serde_json::{Value, json};

const REPO: &str = "Ordinality-Labs/ordinality";
const REF: &str = "refs/heads/feat";
const HEAD_SHA: &str = "1111111111111111111111111111111111111111";
const BASE_SHA: &str = "3333333333333333333333333333333333333333";
const TREE_SHA: &str = "4444444444444444444444444444444444444444";
const DIGEST: &str = "sha256:abcdef0123456789";
const ACCOUNT: &str = "github:github.com:42";

struct DispatchCli {
    root: PathBuf,
    store: PathBuf,
}

impl DispatchCli {
    fn new(label: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("sup-dispatch-cli-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let store = root.join("supremal.db");
        Self { root, store }
    }

    fn run_sup(&self, args: &[&str], expected_code: i32) -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&self.root)
            .env("SUP_DATA_DIR", self.root.join("data"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected_code), "{output:?}");
        let response: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(response["schema"], "ordinality.forge.v1");
        assert_eq!(response["ok"], expected_code == 0);
        response["data"].clone()
    }
}

impl Drop for DispatchCli {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn dispatch_run_enforces_permanent_account_and_pauses_over_budget_without_invoking_gh() {
    let cli = DispatchCli::new("budget-pause");
    let store_str = cli.store.to_str().unwrap();

    // Reject non-permanent / ambient-style account identifiers.
    let bad = cli.run_sup(
        &[
            "dispatch",
            "run",
            "--id",
            "disp-bad-acct",
            "--profile",
            "work",
            "--account",
            "not-an-account",
            "--repository",
            REPO,
            "--ref",
            REF,
            "--revision",
            HEAD_SHA,
            "--store",
            store_str,
            "--json",
        ],
        1,
    );
    assert!(
        bad["error"]
            .as_str()
            .unwrap()
            .contains("provider:instance:permanent-user-id")
    );

    // Configure a tight daily budget so the dispatch pauses before any gh invocation.
    cli.run_sup(
        &[
            "budget",
            "set",
            "--day",
            "daily",
            "--repository",
            REPO,
            "--money",
            "10",
            "--minutes",
            "5",
            "--store",
            store_str,
            "--json",
        ],
        0,
    );
    cli.run_sup(
        &[
            "budget",
            "credit",
            "--provider",
            "github-actions",
            "--account",
            ACCOUNT,
            "--balance",
            "0",
            "--expires-at-ms",
            "253402300799999",
            "--store",
            store_str,
            "--json",
        ],
        0,
    );

    let paused = cli.run_sup(
        &[
            "dispatch",
            "run",
            "--id",
            "disp-over",
            "--profile",
            "work",
            "--account",
            ACCOUNT,
            "--repository",
            REPO,
            "--ref",
            REF,
            "--revision",
            HEAD_SHA,
            "--money",
            "50",
            "--minutes",
            "4",
            "--quota-minutes",
            "100",
            "--store",
            store_str,
            "--json",
        ],
        0,
    );
    assert_eq!(paused["dispatched"], false);
    assert_eq!(paused["status"], "pending_approval");
    assert_eq!(paused["budget"]["id"], "disp-over");
    assert_eq!(paused["budget"]["state"], "pending_approval");

    // Verify it appears in `sup budget pending --json`.
    let pending = cli.run_sup(&["budget", "pending", "--store", store_str, "--json"], 0);
    assert_eq!(pending["jobs"].as_array().unwrap().len(), 1);
    assert_eq!(pending["jobs"][0]["id"], "disp-over");

    // Deny the job and ensure dispatch refuses to run.
    cli.run_sup(
        &[
            "budget",
            "deny",
            "--id",
            "disp-over",
            "--store",
            store_str,
            "--json",
        ],
        0,
    );
    let denied = cli.run_sup(
        &[
            "dispatch",
            "run",
            "--id",
            "disp-over",
            "--profile",
            "work",
            "--account",
            ACCOUNT,
            "--repository",
            REPO,
            "--ref",
            REF,
            "--revision",
            HEAD_SHA,
            "--store",
            store_str,
            "--json",
        ],
        1,
    );
    assert!(denied["error"].as_str().unwrap().contains("denied"));
}

#[test]
fn dispatch_list_and_gate_report_completed_lost_and_bound_evidence_counts() {
    let cli = DispatchCli::new("list-and-gate");
    let store_str = cli.store.to_str().unwrap();

    // Empty store reports zero runs cleanly.
    let empty_list = cli.run_sup(
        &[
            "dispatch",
            "list",
            "--repository",
            REPO,
            "--store",
            store_str,
            "--json",
        ],
        0,
    );
    assert_eq!(
        empty_list,
        json!({"repository": REPO, "count": 0, "runs": []})
    );

    let store = SqliteStore::open(&cli.store).unwrap();
    let sample =
        |id: &str, run_id: Option<u64>, head_sha: &str, status: &str| DispatchedRunRecord {
            id: id.into(),
            idempotency_key: format!("key-{id}"),
            repository: REPO.into(),
            workflow: "check.yml".into(),
            target_ref: REF.into(),
            head_sha: head_sha.into(),
            runner_label: "ord-local".into(),
            destination_id: "ord-local".into(),
            github_run_id: run_id,
            status: status.into(),
            conclusion: (status == "completed").then(|| "success".into()),
            superseded_by: None,
            duration_secs: 60,
            minutes_used: 1,
            created_at_ms: 1_000,
            updated_at_ms: 2_000,
        };

    // 1 verified completed run with bound CiResult + matching runner label.
    store
        .upsert_dispatched_run(&sample("disp-1", Some(1001), HEAD_SHA, "completed"))
        .unwrap();
    // 1 completed run without bound CiResult (counts as lost / unverified).
    store
        .upsert_dispatched_run(&sample(
            "disp-2",
            Some(1002),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "completed",
        ))
        .unwrap();
    // 1 unconfirmed run.
    store
        .upsert_dispatched_run(&sample(
            "disp-3",
            None,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "unconfirmed",
        ))
        .unwrap();
    // 1 active run.
    store
        .upsert_dispatched_run(&sample(
            "disp-4",
            Some(1004),
            "cccccccccccccccccccccccccccccccccccccccc",
            "in_progress",
        ))
        .unwrap();

    store
        .append_ci_result(
            CiScope {
                provider: "github",
                instance: "github.com",
                repository: REPO,
            },
            &CiResult {
                binding: CheckBinding {
                    tree: Some(TREE_SHA.into()),
                    commit: Some(HEAD_SHA.into()),
                    base: Some(BASE_SHA.into()),
                    check: Some("check (linux)".into()),
                    workflow_digest: Some(DIGEST.into()),
                    environment: Some("ord-local".into()),
                    reporter: Some("github-app:15368".into()),
                },
                reporter_trust: ReporterTrust::Trusted,
                attempt: Some(1),
                conclusion: Some("success".into()),
            },
        )
        .unwrap();
    drop(store);

    let all = cli.run_sup(
        &[
            "dispatch",
            "list",
            "--repository",
            REPO,
            "--store",
            store_str,
            "--json",
        ],
        0,
    );
    assert_eq!(all["count"], 4);

    let active = cli.run_sup(
        &[
            "dispatch",
            "list",
            "--repository",
            REPO,
            "--ref",
            REF,
            "--active",
            "--store",
            store_str,
            "--json",
        ],
        0,
    );
    assert_eq!(active["count"], 2);

    let gate = cli.run_sup(
        &[
            "dispatch",
            "gate",
            "--repository",
            REPO,
            "--store",
            store_str,
            "--json",
        ],
        0,
    );
    assert_eq!(gate["target_jobs"], 100);
    assert_eq!(gate["total_runs"], 4);
    assert_eq!(gate["completed_runs"], 2);
    assert_eq!(gate["active_runs"], 1);
    assert_eq!(gate["unconfirmed_runs"], 1);
    assert_eq!(gate["lost_runs"], 2);
    assert_eq!(gate["bound_ci_results"], 1);
    assert_eq!(gate["trusted_bound_ci_results"], 1);
    assert_eq!(gate["completed_with_evidence"], 1);
    assert_eq!(gate["completed_without_evidence"], 1);
    assert_eq!(gate["runner_verified_runs"], 1);
    assert_eq!(gate["runner_unverified_runs"], 1);
    assert_eq!(gate["verified_jobs"], 1);
    assert_eq!(gate["remaining_jobs"], 99);
    assert_eq!(gate["gate_passed"], false);
}
