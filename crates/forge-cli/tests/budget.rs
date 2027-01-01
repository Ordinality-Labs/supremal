use std::path::PathBuf;
use std::process::Command;

use forge_core::action::{ActionClass, ActionKind, ActionState};
use forge_store::{GrantRecord, SqliteStore};
use serde_json::{Value, json};

struct BudgetCli(PathBuf);

impl BudgetCli {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sup-budget-{}-{label}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn run(&self, args: &[&str], code: i32) -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&self.0)
            .arg("budget")
            .args(args)
            .args(["--store", "budget.db", "--json"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        let response: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(response["schema"], "ordinality.forge.v1");
        assert_eq!(response["ok"], code == 0);
        response["data"].clone()
    }

    fn reserve(&self, id: &str, flags: &[&str]) -> Value {
        let mut args = vec![
            "reserve",
            "--id",
            id,
            "--repository",
            "org/repo",
            "--provider",
            "ci",
            "--agent",
            "bot",
            "--account",
            "shared",
        ];
        args.extend_from_slice(flags);
        self.run(&args, 0)
    }

    fn seed_spend_grant(&self, id: &str, actor: &str, kinds: &str) {
        let mut store = SqliteStore::open(self.0.join("budget.db")).unwrap();
        store
            .save_grant(&GrantRecord {
                id: id.into(),
                actor: actor.into(),
                repository: "org/repo".into(),
                max_class: ActionClass::A3.as_str().into(),
                kinds: kinds.into(),
                expires_at_ms: 253_402_300_799_999,
                rate_limit_count: 100,
                rate_limit_window_ms: 60_000,
                issued_by: "human:admin".into(),
                created_at_ms: 1,
            })
            .unwrap();
    }
}

impl Drop for BudgetCli {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn reserve_waits_for_approval_then_compares_costs_and_records_spend() {
    let cli = BudgetCli::new("approval");
    assert_eq!(cli.run(&["list"], 0), json!({"budgets":[]}));
    assert_eq!(
        cli.run(&["credit", "--provider", "ci", "--account", "shared"], 0),
        json!({"credit":null})
    );
    assert_eq!(
        cli.run(
            &["set", "--day", "daily", "--money", "2", "--minutes", "10"],
            0
        )["id"],
        1
    );
    let credit = cli.run(
        &[
            "credit",
            "--provider",
            "ci",
            "--account",
            "shared",
            "--balance",
            "3",
            "--expires-at-ms",
            "253402300799999",
        ],
        0,
    );
    assert_eq!(credit["credit"]["expired"], false);
    let pending = cli.reserve(
        "job",
        &["--money", "5", "--minutes", "4", "--quota-minutes", "10"],
    );
    assert_eq!(pending["state"], "pending_approval");
    assert_eq!(pending["estimate"]["list_usd_micros"], 5);
    assert_eq!(pending["estimate"]["net_usd_micros"], 2);
    assert_eq!(
        pending["estimate"]["credit_expires_at_ms"],
        253_402_300_799_999_i64
    );
    assert_eq!(pending["reason"], "budget 1 exceeded by 3 USD microdollars");
    assert_eq!(cli.run(&["status", "--id", "job"], 0), pending);
    cli.seed_spend_grant("grant-spend", "human:alice", ActionKind::Spend.as_str());
    let approved = cli.run(
        &[
            "approve",
            "--id",
            "job",
            "--human",
            "human:alice",
            "--grant",
            "grant-spend",
        ],
        0,
    );
    assert_eq!(approved["state"], "reserved");
    assert_eq!(approved["approver"], "human:alice");
    assert_eq!(approved["approver_role"], "human");
    let action_id = approved["action_id"].as_str().unwrap();
    {
        let store = SqliteStore::open_readonly(cli.0.join("budget.db")).unwrap();
        let action = store.get_action(action_id).unwrap().unwrap();
        assert_eq!(action.action_class, ActionClass::A3.as_str());
        assert_eq!(action.state, ActionState::Confirmed.as_str());
        let log = store.list_action_log(action_id).unwrap();
        assert!(log.iter().any(|e| e.entry.state == "confirmed"));
        assert!(log.iter().all(|e| e.entry.initiator == "human:alice"));
    }
    let result = cli.run(
        &[
            "settle",
            "--id",
            "job",
            "--money",
            "4",
            "--minutes",
            "3",
            "--net-money",
            "1",
        ],
        0,
    );
    assert_eq!(result["state"], "settled");
    assert_eq!(
        result["actual_minus_estimate"],
        json!({"list_usd_micros": -1, "net_usd_micros": -1, "minutes": -1})
    );
    let list = cli.run(&["list"], 0);
    assert_eq!(
        list["budgets"][0]["spent"],
        json!({"usd_micros":"4", "minutes":"3"})
    );
    assert_eq!(
        list["budgets"][0]["reserved"],
        json!({"usd_micros":"0", "minutes":"0"})
    );
}

#[test]
fn a_credit_refresh_can_identify_jobs_already_billed() {
    let cli = BudgetCli::new("credit-refresh");
    let account = ["credit", "--provider", "ci", "--account", "shared"];
    let credit = |balance| {
        let mut args = account.to_vec();
        args.extend(["--balance", balance, "--expires-at-ms", "253402300799999"]);
        args
    };
    cli.run(&["set", "--money", "100", "--minutes", "100"], 0);
    cli.run(&credit("15"), 0);
    for id in ["first", "second"] {
        assert_eq!(
            cli.reserve(
                id,
                &["--money", "5", "--minutes", "1", "--quota-minutes", "100"]
            )["state"],
            "reserved"
        );
    }
    let mut invalid = account.to_vec();
    invalid.extend(["--billed-job", "first"]);
    cli.run(&invalid, 64);
    let mut new_balance = credit("5");
    new_balance.extend(["--billed-job", "first", "--billed-job", "second"]);
    cli.run(&new_balance, 0);
    for id in ["first", "second"] {
        cli.run(
            &[
                "settle",
                "--id",
                id,
                "--money",
                "5",
                "--minutes",
                "1",
                "--net-money",
                "0",
            ],
            0,
        );
    }
    assert_eq!(cli.run(&account, 0)["credit"]["balance_usd_micros"], 5);
}

#[test]
fn unknown_input_and_invalid_transitions_are_reported_and_cancel_releases_reservations() {
    let cli = BudgetCli::new("errors");
    cli.run(&["set", "--day", "2100-02-29", "--money", "1"], 64);
    cli.run(&["set", "--day", "2000-02-29", "--money", "1"], 0);
    assert_eq!(
        cli.run(&["list", "--day", "1970-01-01"], 0)["budgets"][0]["utc_day_since_epoch"],
        11016
    );
    cli.run(&["set"], 1);
    cli.run(&["status", "--id", "absent"], 1);
    let pending = cli.reserve("unknown", &[]);
    assert_eq!(pending["state"], "pending_approval");
    assert_eq!(pending["estimate"]["list_usd_micros"], Value::Null);
    cli.seed_spend_grant("grant-spend", "human:alice", ActionKind::Spend.as_str());
    cli.seed_spend_grant(
        "grant-dispatch",
        "human:alice",
        ActionKind::DispatchJob.as_str(),
    );
    // Missing --human and --grant flags fail with usage error (64) and leave job unchanged.
    cli.run(&["approve", "--id", "unknown"], 64);
    cli.run(
        &["approve", "--id", "unknown", "--human", "human:alice"],
        64,
    );
    // Missing ceilings for unknown price fails (1) and leaves job pending.
    cli.run(
        &[
            "approve",
            "--id",
            "unknown",
            "--human",
            "human:alice",
            "--grant",
            "grant-spend",
        ],
        1,
    );
    // Non-Spend grant fails (1) and leaves job pending.
    cli.run(
        &[
            "approve",
            "--id",
            "unknown",
            "--human",
            "human:alice",
            "--grant",
            "grant-dispatch",
            "--money",
            "1",
            "--minutes",
            "1",
        ],
        1,
    );
    assert_eq!(
        cli.run(&["status", "--id", "unknown"], 0)["state"],
        "pending_approval"
    );
    cli.run(&["cancel", "--id", "unknown"], 1);
    assert_eq!(
        cli.run(&["deny", "--id", "unknown", "--human", "human:alice"], 0)["state"],
        "denied"
    );
    {
        let store = SqliteStore::open_readonly(cli.0.join("budget.db")).unwrap();
        let deny_log = store.list_action_log("budget-deny:unknown").unwrap();
        assert_eq!(deny_log.len(), 1);
        assert_eq!(deny_log[0].entry.event_kind, "budget_denied");
        assert_eq!(deny_log[0].entry.initiator, "human:alice");
    }
    cli.run(
        &[
            "approve",
            "--id",
            "unknown",
            "--human",
            "human:alice",
            "--grant",
            "grant-spend",
            "--money",
            "1",
            "--minutes",
            "1",
        ],
        1,
    );
    cli.reserve("approved", &[]);
    assert_eq!(
        cli.run(
            &[
                "approve",
                "--id",
                "approved",
                "--human",
                "human:alice",
                "--grant",
                "grant-spend",
                "--money",
                "1",
                "--minutes",
                "1"
            ],
            0
        )["state"],
        "reserved"
    );
    cli.run(
        &[
            "settle",
            "--id",
            "approved",
            "--money",
            "0",
            "--minutes",
            "1",
            "--net-money",
            "1",
        ],
        1,
    );
    assert_eq!(
        cli.run(&["cancel", "--id", "approved"], 0)["state"],
        "canceled"
    );
}

#[test]
fn concurrent_cli_processes_keep_one_shared_budget_without_overbooking() {
    let cli = BudgetCli::new("process-contention");
    cli.run(&["set", "--money", "30", "--minutes", "100"], 0);
    cli.run(
        &[
            "credit",
            "--provider",
            "ci",
            "--account",
            "shared",
            "--balance",
            "0",
            "--expires-at-ms",
            "253402300799999",
        ],
        0,
    );
    let gate = std::sync::Barrier::new(8);
    let results = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|id| {
                let cli = &cli;
                let gate = &gate;
                scope.spawn(move || {
                    gate.wait();
                    cli.reserve(
                        &format!("parallel-{id}"),
                        &["--money", "10", "--minutes", "1", "--quota-minutes", "100"],
                    )
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(
        results
            .iter()
            .filter(|job| job["state"] == "reserved")
            .count(),
        3
    );
    assert_eq!(
        results
            .iter()
            .filter(|job| job["state"] == "pending_approval")
            .count(),
        5
    );
    let list = cli.run(&["list"], 0);
    assert_eq!(list["budgets"][0]["reserved"]["usd_micros"], "30");
}

#[test]
fn emergency_stop_blocks_budget_approve_and_deny_without_mutating_pending_jobs() {
    let cli = BudgetCli::new("stop-fence");
    let pending = cli.reserve("stopped-job", &[]);
    assert_eq!(pending["state"], "pending_approval");
    cli.seed_spend_grant("grant-spend", "human:alice", ActionKind::Spend.as_str());

    let db = cli.0.join("budget.db");
    let _ = SqliteStore::stop_at_path(&db, 100, "human:ops", "incident").unwrap();

    let approve_err = cli.run(
        &[
            "approve",
            "--id",
            "stopped-job",
            "--human",
            "human:alice",
            "--grant",
            "grant-spend",
            "--money",
            "10",
            "--minutes",
            "5",
        ],
        1,
    );
    assert!(
        approve_err["error"]
            .as_str()
            .unwrap_or_default()
            .contains("automation is stopped"),
        "{approve_err}"
    );
    let deny_err = cli.run(
        &["deny", "--id", "stopped-job", "--human", "human:alice"],
        1,
    );
    assert!(
        deny_err["error"]
            .as_str()
            .unwrap_or_default()
            .contains("automation is stopped"),
        "{deny_err}"
    );
    assert_eq!(
        cli.run(&["status", "--id", "stopped-job"], 0)["state"],
        "pending_approval"
    );
}
