mod common;

use common::CheckoutGuard;
use serde_json::{Value, json};

struct BudgetCli(CheckoutGuard);

impl BudgetCli {
    fn new(label: &str) -> Self {
        Self(CheckoutGuard::new(label))
    }

    fn run(&self, args: &[&str], code: i32) -> Value {
        let db = self.0.scratch_dir().join("budget.db");
        let output = self
            .0
            .sup_command()
            .arg("budget")
            .args(args)
            .arg("--store")
            .arg(db)
            .arg("--json")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        let response: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(response["schema"], "ordinality.forge.v1");
        assert_eq!(response["ok"], code == 0);
        response["data"].clone()
    }

    fn assert_clean(&self) {
        self.0.assert_clean();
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
    assert_eq!(cli.run(&["approve", "--id", "job"], 0)["state"], "reserved");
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
    cli.assert_clean();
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
    cli.assert_clean();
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
    cli.run(&["approve", "--id", "unknown"], 1);
    cli.run(&["cancel", "--id", "unknown"], 1);
    assert_eq!(cli.run(&["deny", "--id", "unknown"], 0)["state"], "denied");
    cli.run(
        &[
            "approve",
            "--id",
            "unknown",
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
    cli.assert_clean();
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
    cli.assert_clean();
}
